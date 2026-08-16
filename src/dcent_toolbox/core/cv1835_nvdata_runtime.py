# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Experimental, fail-closed CV1835 ``/nvdata`` runtime lifecycle.

This module deliberately implements less than an operating-system installer.
The held CV1835/VNish evidence proves a persistent ext4 ``/nvdata`` partition
and an externally re-run root-overlay helper.  It does not prove an automatic
on-device boot hook.  Consequently this executor can only publish verified
regular files below ``/nvdata/anthillos/dcentos-runtime-candidate`` on an
*already-open* and exactly identified runtime.

The held Phoenix 0.5.0 and Hashcore 1.4.0 binaries independently prove a
one-shot *external* janitor sequence for the exact persistent vendor overlay:
check ``/etc/fw-info``, require ``/nvdata/anthillos``, identify ``cvctrl``, and
run ``cd /nvdata/anthillos/scripts && ./boot``.  This module admits that exact
hash-pinned helper behind separate authorization and a reconnect/readback
postcondition.  It does not generalize the helper into an on-device boot hook.

Candidate staging never starts a payload and never writes GPT, FIP, boot
images, raw eMMC, kernel modules, GPIO, or service state.  The separately
gated vendor reinjection helper does mutate the volatile root, services,
mounts, and GPIO exactly as its pinned bytes specify, and may start the vendor
miner.  It never starts the DCENT candidate.  Every transaction is serialized,
preserves the managed candidate/rollback chain, and is read back before a
truth-scoped success is returned.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final, Mapping, Protocol

from dcent_toolbox.core.cv1835_nvdata_prep import (
    ADMITTED_BOARD_TARGET,
    ADMITTED_SOURCE_RUNTIME,
    OPERATION_KIND,
    MAX_RUNTIME_CONFIG_BYTES,
    MAX_RUNTIME_PAYLOAD_BYTES,
    RAW_BOOT_HELPER_SHA256,
    RAW_BOOTOS_SHA256,
    RAW_OVERLAY_SHA256,
    RAW_UPDATEOS_SHA256,
)


RUNTIME_OPERATION_KIND: Final = "cv1835-open-runtime-nvdata-staging"
RUNTIME_PROOF_SCOPE: Final = "nvdata_candidate_bytes_readback_verified"
ROLLBACK_PROOF_SCOPE: Final = "nvdata_candidate_rollback_readback_verified"
REINJECTION_OPERATION_KIND: Final = "cv1835-external-vendor-overlay-reinjection"
REINJECTION_PROOF_SCOPE: Final = (
    "external_vendor_overlay_postcondition_and_candidate_readback_verified"
)
CANDIDATE_ROOT: Final = "/nvdata/anthillos/dcentos-runtime-candidate"
MANIFEST_NAME: Final = "CV1835_NVDATA_PREPARATION.json"
DEPLOYMENT_NAME: Final = ".dcentos-deployment.json"
LOCK_PATH: Final = "/nvdata/anthillos/.dcentos-runtime.lock"
EXPECTED_SUBTYPE: Final = "CVCtrl_BHB42XXX"
EXPECTED_SUBTYPE_SHA256: Final = (
    "5b8d906a19c13791f6ffe68a68add1ed3ee99b0afa1632cbde42289b0b8da369"
)
EXPECTED_FW_INFO_SHA256: Final = (
    "cd2ae52528a40892d5485483c11e2f99914d0b01495e3eb34ab32b5920870e6f"
)
VENDOR_REINJECTION_HELPER: Final = "/nvdata/anthillos/scripts/boot"
VENDOR_CONFIG_ROOT: Final = "/nvdata/anthillos/config"
VENDOR_REINJECTION_TIMEOUT_SECONDS: Final = 120
MAX_METADATA_BYTES: Final = 64 * 1024
_ID_RE: Final = re.compile(r"^[0-9a-f]{16}$")
_TARGET_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
_SHA256_RE: Final = re.compile(r"^[0-9a-f]{64}$")

_VENDOR_HASHES: Final = {
    "/nvdata/anthillos/scripts/boot": RAW_BOOT_HELPER_SHA256,
    "/nvdata/anthillos/scripts/bootos.sh": RAW_BOOTOS_SHA256,
    "/nvdata/anthillos/scripts/updateos.sh": RAW_UPDATEOS_SHA256,
    "/nvdata/anthillos/overlay.tar.gz": RAW_OVERLAY_SHA256,
}

# These executables/actions are never needed by this narrow staging lane.  A
# static check is applied to every fixed command before it reaches a session.
_FORBIDDEN_COMMAND_PATTERNS: Final = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(^|[;&|()\s])dd([;&|()\s]|$)",
        r"(^|[;&|()\s])(s?gdisk|parted|fdisk|blkdiscard)([;&|()\s]|$)",
        r"(^|[;&|()\s])mkfs(?:\.[a-z0-9]+)?([;&|()\s]|$)",
        r"(^|[;&|()\s])(flash_erase|nandwrite|fw_setenv)([;&|()\s]|$)",
        r"(^|[;&|()\s])(reboot|poweroff|halt)([;&|()\s]|$)",
        r"(^|[;&|()\s])(insmod|modprobe|rmmod|devmem)([;&|()\s]|$)",
        r"(^|[;&|()\s])(kill|killall|service|systemctl)([;&|()\s]|$)",
        r"(^|[;&|()\s])(mount|umount)([;&|()\s]|$)",
        r"/sys/class/gpio|/dev/mem",
        r">\s*/dev/mmcblk",
    )
)


class Cv1835RuntimeRefused(ValueError):
    """Raised before a write when authorization, identity, or input is unsafe."""


class Cv1835RuntimeRemoteError(RuntimeError):
    """Raised on a fail-closed remote operation without embedding remote output."""


class Cv1835RuntimeSession(Protocol):
    """Minimal session surface shared by SSHSession and NodeSSHSession."""

    async def exec_command(self, cmd: str, timeout: float = 30.0) -> tuple[int, str]: ...

    async def upload_file(self, local_path: str, remote_path: str) -> None: ...

    async def upload_bytes(
        self, data: bytes, remote_path: str, mode: int = 0o644
    ) -> None: ...


@dataclass(frozen=True)
class Cv1835RuntimeAuthorization:
    """Explicit operator authorization bound to one target and operation."""

    operation: str
    target: str
    board_target: str
    allow_nvdata_candidate_write: bool
    acknowledge_external_reinjection_required: bool
    confirmation_token: str


@dataclass(frozen=True)
class Cv1835ReinjectionAuthorization:
    """Explicit authority for one exact external vendor-overlay reinjection."""

    operation: str
    target: str
    board_target: str
    deployment_id: str
    allow_vendor_overlay_reinjection: bool
    acknowledge_vendor_helper_volatile_mutations: bool
    acknowledge_vendor_miner_may_start: bool
    acknowledge_no_local_boot_hook: bool
    confirmation_token: str


@dataclass(frozen=True)
class Cv1835RuntimePreflight:
    """Typed exact-identity result for an already-open held runtime."""

    target: str
    uid: int
    subtype: str
    firmware_model: str
    firmware_platform: str
    firmware_version: str
    firmware_install_type: str
    subtype_sha256: str
    firmware_sha256: str
    nvdata_device: str
    nvdata_filesystem: str
    nvdata_rw: bool
    nvdata_free_bytes: int
    vendor_hashes: Mapping[str, str]
    identity_state: str = "exact_already_open_runtime"


@dataclass(frozen=True)
class Cv1835RuntimeResult:
    """Truth-scoped result; never represents an install or payload start."""

    target: str
    operation: str
    deployment_id: str
    candidate_path: str
    proof_scope: str
    readback_verified: bool
    prior_candidate_preserved: bool
    rollback_path: str | None
    external_reinjection_required: bool = True
    payload_started: bool = False
    boot_hook_installed: bool = False
    os_install_proven: bool = False
    raw_storage_written: bool = False


@dataclass(frozen=True)
class Cv1835ReinjectionPreflight:
    """Exact external-janitor state for one managed candidate deployment."""

    target: str
    deployment_id: str
    runtime_state: str
    anthillos_active: bool
    subtype: str
    subtype_sha256: str
    firmware_sha256: str | None
    nvdata_device: str
    nvdata_filesystem: str
    vendor_hashes: Mapping[str, str]
    rollback_path: str
    rollback_present: bool
    rollback_deployment_id: str | None
    candidate_readback_verified: bool = True
    local_boot_hook_proven: bool = False


@dataclass(frozen=True)
class Cv1835ReinjectionTrigger:
    """A trigger acknowledgement; it is not a reinjection success claim."""

    target: str
    deployment_id: str
    trigger_started: bool
    already_active: bool
    pretrigger_candidate_readback_verified: bool
    pretrigger_rollback_present: bool
    pretrigger_rollback_deployment_id: str | None
    verification_required: bool
    log_path: str | None
    vendor_helper_sha256: str = RAW_BOOT_HELPER_SHA256
    local_dcent_payload_started: bool = False
    local_boot_hook_installed: bool = False
    raw_storage_written: bool = False


@dataclass(frozen=True)
class Cv1835ReinjectionResult:
    """Verified postcondition of one external vendor-overlay reinjection."""

    target: str
    deployment_id: str
    operation: str
    proof_scope: str
    vendor_overlay_active: bool
    vendor_runtime_hash_verified: bool
    candidate_readback_verified: bool
    candidate_rollback_preserved: bool
    external_janitor_required_after_next_power_cycle: bool = True
    vendor_miner_may_have_started: bool = True
    local_dcent_payload_started: bool = False
    local_boot_hook_installed: bool = False
    os_install_proven: bool = False
    raw_storage_written: bool = False
    boot_chain_written: bool = False


@dataclass(frozen=True)
class _BundleFile:
    path: Path
    name: str
    size: int
    sha256: str
    mode: str


@dataclass(frozen=True)
class _Bundle:
    directory: Path
    manifest_path: Path
    manifest_bytes: bytes
    manifest_sha256: str
    files: tuple[_BundleFile, ...]

    @property
    def required_remote_bytes(self) -> int:
        # Room for the candidate, its rollback rename, metadata, and filesystem
        # bookkeeping.  The old candidate is already consuming its own space.
        return sum(item.size for item in self.files) + len(self.manifest_bytes) + 1024 * 1024


@dataclass(frozen=True)
class _PersistentPreflight:
    target: str
    uid: int
    subtype: str
    subtype_sha256: str
    nvdata_device: str
    nvdata_filesystem: str
    nvdata_free_bytes: int
    vendor_hashes: Mapping[str, str]


def stage_confirmation_token(target: str) -> str:
    """Return the exact typed token for one target's staging operation."""

    _validate_target(target)
    return f"CV1835-STAGE:{target}:{ADMITTED_BOARD_TARGET}"


def rollback_confirmation_token(target: str, deployment_id: str) -> str:
    """Return the exact typed token for one transaction rollback."""

    _validate_target(target)
    _validate_deployment_id(deployment_id)
    return f"CV1835-ROLLBACK:{target}:{ADMITTED_BOARD_TARGET}:{deployment_id}"


def reinjection_confirmation_token(target: str, deployment_id: str) -> str:
    """Return the exact typed token for one external reinjection attempt."""

    _validate_target(target)
    _validate_deployment_id(deployment_id)
    return f"CV1835-REINJECT:{target}:{ADMITTED_BOARD_TARGET}:{deployment_id}"


def plan_cv1835_external_reinjection(
    *, target: str, deployment_id: str
) -> dict[str, Any]:
    """Return a no-contact plan for one Phoenix-style external janitor pass."""

    _validate_target(target)
    _validate_deployment_id(deployment_id)
    return {
        "schema": 1,
        "operation_kind": REINJECTION_OPERATION_KIND,
        "target": target,
        "deployment_id": deployment_id,
        "board_target": ADMITTED_BOARD_TARGET,
        "source_runtime": ADMITTED_SOURCE_RUNTIME,
        "device_contact": "none",
        "execution_state": "not_started",
        "default_action": "refuse_contact",
        "external_janitor_mode": "explicit_one_shot_only",
        "fleet_scan_supported": False,
        "automatic_repeat_authorized": False,
        "automatic_on_device_boot_hook_proven": False,
        "local_dcent_payload_start_authorized": False,
        "os_install_authorized": False,
        "ssh_host_key_gate": (
            "existing_pin_or_explicit_first_contact_acknowledgement_then_pinned_reconnect"
        ),
        "vendor_helper": VENDOR_REINJECTION_HELPER,
        "vendor_helper_sha256": RAW_BOOT_HELPER_SHA256,
        "vendor_helper_timeout_seconds": VENDOR_REINJECTION_TIMEOUT_SECONDS,
        "required_preconditions": [
            "uid 0 on the exact CVCtrl_BHB42XXX carrier",
            "exact held /etc/subtype hash",
            "writable ext4 /dev/mmcblk0p7 mounted at /nvdata",
            "exact held AnthillOS 1.2.6 boot/bootos/updateos/overlay hashes",
            "exact managed deployment candidate with full hash/mode readback",
            "inactive /etc/fw-info marker or exact held active /etc/fw-info hash",
        ],
        "explicit_acknowledgements": [
            "the vendor helper mutates the volatile root, mounts, services, and GPIO",
            "the vendor helper may start the vendor mining service",
            "no local automatic boot hook is installed or claimed",
        ],
        "lifecycle": [
            "connect through the pinned shared SSH identity gate",
            "serialize and repeat the complete exact preflight",
            "if inactive, launch only the exact hash-pinned vendor boot helper",
            "wait the bounded external restore interval",
            "reconnect through the same pinned host identity",
            "serialize and verify exact AnthillOS / candidate / vendor postconditions",
        ],
        "proof_ceiling": REINJECTION_PROOF_SCOPE,
        "remaining_hardware_witness": (
            "power-cycle the exact unit, witness helper completion and safe hardware state, "
            "then separately qualify DCENT runtime start"
        ),
        "forbidden_mutations": [
            "GPT/FIP/boot/partition writes",
            "raw /dev/mmcblk* writes",
            "DCENT candidate start",
            "local boot-hook installation",
            "unattended subnet scanning or repeated reinjection",
        ],
        "required_confirmation_token": reinjection_confirmation_token(
            target, deployment_id
        ),
    }


def plan_cv1835_runtime_staging(*, target: str, bundle_dir: Path) -> dict[str, Any]:
    """Validate a local bundle and return a no-contact, no-write plan."""

    _validate_target(target)
    bundle = _load_bundle(bundle_dir)
    return {
        "schema": 1,
        "operation_kind": RUNTIME_OPERATION_KIND,
        "target": target,
        "board_target": ADMITTED_BOARD_TARGET,
        "source_runtime": ADMITTED_SOURCE_RUNTIME,
        "candidate_path": CANDIDATE_ROOT,
        "bundle_manifest_sha256": bundle.manifest_sha256,
        "files": [
            {
                "name": item.name,
                "size": item.size,
                "sha256": item.sha256,
                "mode": item.mode,
            }
            for item in bundle.files
        ],
        "device_contact": "none",
        "execution_state": "not_started",
        "default_action": "refuse_contact",
        "ssh_host_key_gate": "existing_pin_or_explicit_first_contact_acknowledgement",
        "proof_ceiling": RUNTIME_PROOF_SCOPE,
        "external_reinjection_required": True,
        "automatic_on_device_boot_hook_proven": False,
        "payload_start_authorized": False,
        "os_install_authorized": False,
        "forbidden_mutations": [
            "raw eMMC or partition writes",
            "GPT/FIP/boot writes",
            "root-overlay extraction",
            "kernel/module/GPIO mutation",
            "service stop/start or reboot",
        ],
        "required_confirmation_token": stage_confirmation_token(target),
    }


async def preflight_cv1835_open_runtime(
    *, session: Cv1835RuntimeSession, target: str, required_bytes: int = 0
) -> Cv1835RuntimePreflight:
    """Read-only exact identity/capability preflight for an open runtime."""

    persistent = await _preflight_persistent_cv1835(
        session=session, target=target, required_bytes=required_bytes
    )
    fw, fw_sha256 = await _read_exact_active_firmware(session)

    return Cv1835RuntimePreflight(
        target=target,
        uid=persistent.uid,
        subtype=persistent.subtype,
        firmware_model=str(fw["model"]),
        firmware_platform=str(fw["platform"]),
        firmware_version=str(fw["fw_version"]),
        firmware_install_type=str(fw["install_type"]),
        subtype_sha256=persistent.subtype_sha256,
        firmware_sha256=fw_sha256,
        nvdata_device=persistent.nvdata_device,
        nvdata_filesystem=persistent.nvdata_filesystem,
        nvdata_rw=True,
        nvdata_free_bytes=persistent.nvdata_free_bytes,
        vendor_hashes=persistent.vendor_hashes,
    )


async def _preflight_persistent_cv1835(
    *, session: Cv1835RuntimeSession, target: str, required_bytes: int = 0
) -> _PersistentPreflight:
    """Validate the exact persistent CV1835 substrate without assuming overlay state."""

    _validate_target(target)
    uid_text = await _read(session, "id -u", "root identity")
    try:
        uid = int(uid_text.strip())
    except ValueError as exc:
        raise Cv1835RuntimeRefused("remote root identity was not parseable") from exc
    if uid != 0:
        raise Cv1835RuntimeRefused("remote session is not uid 0")

    await _require_root_owned_regular_file(session, "/etc/subtype")
    subtype = (await _read(session, "cat /etc/subtype", "board subtype")).strip()
    if subtype != EXPECTED_SUBTYPE:
        raise Cv1835RuntimeRefused("remote board subtype is not the held CV1835 target")
    subtype_sha256 = await _remote_sha256(session, "/etc/subtype", "board identity hash")
    if subtype_sha256 != EXPECTED_SUBTYPE_SHA256:
        raise Cv1835RuntimeRefused("remote board subtype hash is not the held exact target")

    await _require_success(
        session,
        "test -e /sys/class/cvi-base/base_efuse_shadow",
        "CV1835 SoC identity",
    )
    for partition in ("/dev/mmcblk0p5", "/dev/mmcblk0p7"):
        await _require_success(
            session, f"test -b {partition}", "eMMC partition identity"
        )
    await _require_success(
        session,
        "test -d /nvdata && test ! -L /nvdata && "
        'test "$(readlink -f /nvdata)" = /nvdata',
        "nvdata path identity",
    )
    await _require_success(
        session,
        "test -d /nvdata/anthillos && test ! -L /nvdata/anthillos && "
        'test "$(readlink -f /nvdata/anthillos)" = /nvdata/anthillos',
        "anthillos path identity",
    )

    tools = (
        "awk",
        "cat",
        "chmod",
        "df",
        "head",
        "mkdir",
        "mv",
        "readlink",
        "rmdir",
        "sha256sum",
        "stat",
        "sync",
        "wc",
    )
    for tool in tools:
        await _require_success(
            session, f"command -v {tool} >/dev/null", "required toolset"
        )

    mount_text = await _read(
        session,
        "awk '$2 == \"/nvdata\" {print $1 \"|\" $3 \"|\" $4}' /proc/mounts",
        "nvdata mount identity",
    )
    mount_fields = mount_text.strip().split("|")
    if len(mount_fields) != 3:
        raise Cv1835RuntimeRefused("remote nvdata mount identity is ambiguous")
    device, filesystem, options = mount_fields
    if (
        device != "/dev/mmcblk0p7"
        or filesystem != "ext4"
        or "rw" not in options.split(",")
    ):
        raise Cv1835RuntimeRefused(
            "remote nvdata is not the exact writable ext4 partition"
        )

    observed_hashes: dict[str, str] = {}
    for path, expected_hash in _VENDOR_HASHES.items():
        await _require_root_owned_regular_file(
            session, path, executable=(path == VENDOR_REINJECTION_HELPER)
        )
        observed = await _remote_sha256(session, path, "vendor evidence readback")
        if observed != expected_hash:
            raise Cv1835RuntimeRefused("remote vendor evidence hash mismatch")
        observed_hashes[path] = observed

    free_text = await _read(
        session,
        "df -Pk /nvdata | awk 'NR == 2 {print $4}'",
        "nvdata free-space check",
    )
    try:
        free_bytes = int(free_text.strip()) * 1024
    except ValueError as exc:
        raise Cv1835RuntimeRefused(
            "remote nvdata free-space result is invalid"
        ) from exc
    if free_bytes < required_bytes:
        raise Cv1835RuntimeRefused("remote nvdata has insufficient free space")

    return _PersistentPreflight(
        target=target,
        uid=uid,
        subtype=subtype,
        subtype_sha256=subtype_sha256,
        nvdata_device=device,
        nvdata_filesystem=filesystem,
        nvdata_free_bytes=free_bytes,
        vendor_hashes=observed_hashes,
    )


async def _read_exact_active_firmware(
    session: Cv1835RuntimeSession,
) -> tuple[dict[str, Any], str]:
    await _require_root_owned_regular_file(session, "/etc/fw-info")
    fw_raw = await _read(session, "head -c 65537 /etc/fw-info", "runtime identity")
    if len(fw_raw.encode("utf-8")) > MAX_METADATA_BYTES:
        raise Cv1835RuntimeRefused("remote runtime identity metadata is oversized")
    try:
        fw = json.loads(fw_raw)
    except (json.JSONDecodeError, TypeError) as exc:
        raise Cv1835RuntimeRefused("remote runtime identity metadata is invalid") from exc
    expected_fw = {
        "model": "s19jpro",
        "platform": "cv",
        "fw_version": "1.2.6",
        "install_type": "nand",
    }
    if not isinstance(fw, dict) or any(
        fw.get(key) != value for key, value in expected_fw.items()
    ):
        raise Cv1835RuntimeRefused("remote runtime is not the exact held CV1835 source")
    firmware_sha256 = await _remote_sha256(
        session, "/etc/fw-info", "runtime identity hash"
    )
    if firmware_sha256 != EXPECTED_FW_INFO_SHA256:
        raise Cv1835RuntimeRefused("remote runtime identity hash is not the held exact source")
    return fw, firmware_sha256


async def preflight_cv1835_reinjection_state(
    *, session: Cv1835RuntimeSession, target: str, deployment_id: str
) -> Cv1835ReinjectionPreflight:
    """Validate exact active/inactive state for one external janitor pass."""

    _validate_deployment_id(deployment_id)
    persistent = await _preflight_persistent_cv1835(session=session, target=target)
    for tool in ("nohup", "sh", "timeout"):
        await _require_success(
            session, f"command -v {tool} >/dev/null", "reinjection toolset"
        )
    await _require_success(
        session,
        f"test -d {VENDOR_CONFIG_ROOT} && test ! -L {VENDOR_CONFIG_ROOT} && "
        f'test "$(readlink -f {VENDOR_CONFIG_ROOT})" = {VENDOR_CONFIG_ROOT}',
        "vendor config path identity",
    )
    if not await _path_exists(session, CANDIDATE_ROOT):
        raise Cv1835RuntimeRefused("managed runtime candidate is absent")
    await _snapshot_managed_candidate(
        session, CANDIDATE_ROOT, expected_id=deployment_id
    )
    rollback_path = f"/nvdata/anthillos/.dcentos-runtime-backup.{deployment_id}"
    rollback_present = await _path_exists(session, rollback_path)
    rollback_deployment_id = (
        await _snapshot_managed_candidate(session, rollback_path)
        if rollback_present
        else None
    )

    firmware_present = await _path_exists(session, "/etc/fw-info")
    if firmware_present:
        _, firmware_sha256 = await _read_exact_active_firmware(session)
        runtime_state = "exact_anthillos_1_2_6_active"
    else:
        firmware_sha256 = None
        runtime_state = "exact_persistent_anthillos_1_2_6_inactive_stock_root"
    return Cv1835ReinjectionPreflight(
        target=target,
        deployment_id=deployment_id,
        runtime_state=runtime_state,
        anthillos_active=firmware_present,
        subtype=persistent.subtype,
        subtype_sha256=persistent.subtype_sha256,
        firmware_sha256=firmware_sha256,
        nvdata_device=persistent.nvdata_device,
        nvdata_filesystem=persistent.nvdata_filesystem,
        vendor_hashes=persistent.vendor_hashes,
        rollback_path=rollback_path,
        rollback_present=rollback_present,
        rollback_deployment_id=rollback_deployment_id,
    )


async def stage_cv1835_runtime_candidate(
    *,
    session: Cv1835RuntimeSession,
    target: str,
    bundle_dir: Path,
    authorization: Cv1835RuntimeAuthorization,
    deployment_id: str,
) -> Cv1835RuntimeResult:
    """Atomically stage and read back a managed candidate; never start it."""

    _validate_stage_authorization(authorization, target)
    _validate_deployment_id(deployment_id)
    bundle = _load_bundle(bundle_dir)
    await preflight_cv1835_open_runtime(
        session=session, target=target, required_bytes=bundle.required_remote_bytes
    )

    stage_path = f"/nvdata/anthillos/.dcentos-runtime-stage.{deployment_id}"
    backup_path = f"/nvdata/anthillos/.dcentos-runtime-backup.{deployment_id}"
    failed_path = f"/nvdata/anthillos/.dcentos-runtime-failed.{deployment_id}"
    await _acquire_lock(session)
    published = False
    prior_preserved = False
    try:
        # The pre-lock read establishes eligibility; this second full check is
        # the transaction-bound identity.  Refuse if the mount, subtype,
        # firmware, vendor helpers, or free-space view changed while waiting.
        await preflight_cv1835_open_runtime(
            session=session, target=target, required_bytes=bundle.required_remote_bytes
        )
        for path in (stage_path, backup_path, failed_path):
            if await _path_exists(session, path):
                raise Cv1835RuntimeRefused("remote transaction path already exists")

        candidate_exists = await _path_exists(session, CANDIDATE_ROOT)
        if candidate_exists:
            await _snapshot_managed_candidate(session, CANDIDATE_ROOT)

        await _require_success(session, f"mkdir -m 700 {stage_path}", "staging directory")
        record = _deployment_record(deployment_id, bundle)
        try:
            for item in bundle.files:
                await session.upload_file(str(item.path), f"{stage_path}/{item.name}")
                await _require_success(
                    session,
                    f"chmod {item.mode} {stage_path}/{item.name}",
                    "staged file mode",
                )
            await session.upload_bytes(
                bundle.manifest_bytes, f"{stage_path}/{MANIFEST_NAME}", mode=0o600
            )
            await session.upload_bytes(
                record, f"{stage_path}/{DEPLOYMENT_NAME}", mode=0o600
            )
            await _snapshot_managed_candidate(session, stage_path, expected_id=deployment_id)
        except Exception as exc:
            if await _path_exists(session, stage_path):
                await _require_success(
                    session, f"mv {stage_path} {failed_path}", "failed-stage preservation"
                )
            if isinstance(exc, (Cv1835RuntimeRefused, Cv1835RuntimeRemoteError)):
                raise
            raise Cv1835RuntimeRemoteError("candidate upload or staging readback failed") from exc

        if candidate_exists:
            await _require_success(
                session, f"mv {CANDIDATE_ROOT} {backup_path}", "prior candidate backup"
            )
            prior_preserved = True
        try:
            await _require_success(
                session, f"mv {stage_path} {CANDIDATE_ROOT}", "atomic candidate publish"
            )
            published = True
            await _snapshot_managed_candidate(
                session, CANDIDATE_ROOT, expected_id=deployment_id
            )
            await _verify_vendor_hashes(session)
            await _require_success(session, "sync", "nvdata synchronization")
        except Exception as exc:
            await _automatic_stage_rollback(
                session=session,
                deployment_id=deployment_id,
                backup_path=backup_path,
                failed_path=failed_path,
                prior_preserved=prior_preserved,
                published=published,
            )
            if isinstance(exc, (Cv1835RuntimeRefused, Cv1835RuntimeRemoteError)):
                raise Cv1835RuntimeRemoteError(
                    "post-publication readback failed; automatic rollback completed"
                ) from exc
            raise Cv1835RuntimeRemoteError(
                "candidate publication failed; automatic rollback completed"
            ) from exc

        return Cv1835RuntimeResult(
            target=target,
            operation="stage",
            deployment_id=deployment_id,
            candidate_path=CANDIDATE_ROOT,
            proof_scope=RUNTIME_PROOF_SCOPE,
            readback_verified=True,
            prior_candidate_preserved=prior_preserved,
            rollback_path=backup_path if prior_preserved else None,
        )
    finally:
        await _release_lock(session)


async def rollback_cv1835_runtime_candidate(
    *,
    session: Cv1835RuntimeSession,
    target: str,
    authorization: Cv1835RuntimeAuthorization,
    deployment_id: str,
) -> Cv1835RuntimeResult:
    """Withdraw one deployment and atomically restore its verified backup."""

    _validate_rollback_authorization(authorization, target, deployment_id)
    await preflight_cv1835_open_runtime(session=session, target=target)
    backup_path = f"/nvdata/anthillos/.dcentos-runtime-backup.{deployment_id}"
    withdrawn_path = f"/nvdata/anthillos/.dcentos-runtime-withdrawn.{deployment_id}"
    await _acquire_lock(session)
    try:
        await preflight_cv1835_open_runtime(session=session, target=target)
        if await _path_exists(session, withdrawn_path):
            raise Cv1835RuntimeRefused("remote rollback withdrawal path already exists")
        if not await _path_exists(session, CANDIDATE_ROOT):
            raise Cv1835RuntimeRefused("managed runtime candidate is absent")
        await _snapshot_managed_candidate(session, CANDIDATE_ROOT, expected_id=deployment_id)

        backup_exists = await _path_exists(session, backup_path)
        if backup_exists:
            await _snapshot_managed_candidate(session, backup_path)

        await _require_success(
            session, f"mv {CANDIDATE_ROOT} {withdrawn_path}", "candidate withdrawal"
        )
        if backup_exists:
            try:
                await _require_success(
                    session, f"mv {backup_path} {CANDIDATE_ROOT}", "backup restoration"
                )
                await _snapshot_managed_candidate(session, CANDIDATE_ROOT)
                await _verify_vendor_hashes(session)
                await _require_success(session, "sync", "rollback synchronization")
            except Exception as exc:
                if await _path_exists(session, CANDIDATE_ROOT):
                    await _require_success(
                        session,
                        f"mv {CANDIDATE_ROOT} {backup_path}",
                        "rollback reversal backup",
                    )
                await _require_success(
                    session,
                    f"mv {withdrawn_path} {CANDIDATE_ROOT}",
                    "rollback reversal candidate",
                )
                raise Cv1835RuntimeRemoteError(
                    "rollback readback failed; original candidate was restored"
                ) from exc
        else:
            if await _path_exists(session, CANDIDATE_ROOT):
                raise Cv1835RuntimeRemoteError("candidate withdrawal did not leave the path absent")
            await _verify_vendor_hashes(session)
            await _require_success(session, "sync", "withdrawal synchronization")

        return Cv1835RuntimeResult(
            target=target,
            operation="rollback",
            deployment_id=deployment_id,
            candidate_path=CANDIDATE_ROOT,
            proof_scope=ROLLBACK_PROOF_SCOPE,
            readback_verified=True,
            prior_candidate_preserved=True,
            rollback_path=withdrawn_path,
        )
    finally:
        await _release_lock(session)


async def trigger_cv1835_external_reinjection(
    *,
    session: Cv1835RuntimeSession,
    target: str,
    deployment_id: str,
    authorization: Cv1835ReinjectionAuthorization,
) -> Cv1835ReinjectionTrigger:
    """Start one exact vendor reinjection; success requires later verification."""

    _validate_reinjection_authorization(authorization, target, deployment_id)
    await preflight_cv1835_reinjection_state(
        session=session, target=target, deployment_id=deployment_id
    )
    await _acquire_lock(session)
    helper_owns_lock = False
    try:
        preflight = await preflight_cv1835_reinjection_state(
            session=session, target=target, deployment_id=deployment_id
        )
        if preflight.anthillos_active:
            return Cv1835ReinjectionTrigger(
                target=target,
                deployment_id=deployment_id,
                trigger_started=False,
                already_active=True,
                pretrigger_candidate_readback_verified=True,
                pretrigger_rollback_present=preflight.rollback_present,
                pretrigger_rollback_deployment_id=preflight.rollback_deployment_id,
                verification_required=True,
                log_path=None,
            )
        # The background helper owns the transaction lock once this exact
        # command is dispatched.  Its bounded wrapper removes the empty lock
        # after the pinned vendor helper exits or times out.  If transport
        # drops after dispatch, do not race the wrapper by releasing early.
        helper_owns_lock = True
        output = await _read(
            session,
            _vendor_reinjection_command(deployment_id),
            "vendor reinjection trigger",
        )
        if output.strip() != "started":
            raise Cv1835RuntimeRemoteError(
                "remote vendor reinjection trigger acknowledgement was invalid"
            )
        return Cv1835ReinjectionTrigger(
            target=target,
            deployment_id=deployment_id,
            trigger_started=True,
            already_active=False,
            pretrigger_candidate_readback_verified=True,
            pretrigger_rollback_present=preflight.rollback_present,
            pretrigger_rollback_deployment_id=preflight.rollback_deployment_id,
            verification_required=True,
            log_path=None,
        )
    finally:
        if not helper_owns_lock:
            await _release_lock(session)


async def verify_cv1835_external_reinjection(
    *,
    session: Cv1835RuntimeSession,
    target: str,
    deployment_id: str,
    expected_rollback_present: bool,
    expected_rollback_deployment_id: str | None,
) -> Cv1835ReinjectionResult:
    """Verify exact active/vendor/candidate postconditions after reconnect."""

    _validate_target(target)
    _validate_deployment_id(deployment_id)
    await _acquire_lock(session)
    try:
        preflight = await preflight_cv1835_reinjection_state(
            session=session, target=target, deployment_id=deployment_id
        )
        if not preflight.anthillos_active:
            raise Cv1835RuntimeRefused(
                "exact AnthillOS 1.2.6 postcondition is not active"
            )
        if (
            preflight.rollback_present != expected_rollback_present
            or preflight.rollback_deployment_id != expected_rollback_deployment_id
        ):
            raise Cv1835RuntimeRefused(
                "managed candidate rollback state changed across reinjection"
            )
        await _verify_vendor_hashes(session)
        await _snapshot_managed_candidate(
            session, CANDIDATE_ROOT, expected_id=deployment_id
        )
        return Cv1835ReinjectionResult(
            target=target,
            deployment_id=deployment_id,
            operation="external_vendor_overlay_reinjection",
            proof_scope=REINJECTION_PROOF_SCOPE,
            vendor_overlay_active=True,
            vendor_runtime_hash_verified=(
                preflight.firmware_sha256 == EXPECTED_FW_INFO_SHA256
            ),
            candidate_readback_verified=True,
            candidate_rollback_preserved=True,
        )
    finally:
        await _release_lock(session)


def result_as_dict(
    result: Cv1835RuntimeResult | Cv1835ReinjectionResult | Cv1835ReinjectionTrigger,
) -> dict[str, Any]:
    """Return a stable JSON-safe result mapping."""

    return asdict(result)


def _validate_target(target: str) -> None:
    if not _TARGET_RE.fullmatch(target):
        raise Cv1835RuntimeRefused("target must be an explicit IP address or hostname")


def _validate_deployment_id(deployment_id: str) -> None:
    if not _ID_RE.fullmatch(deployment_id):
        raise Cv1835RuntimeRefused("deployment id must be exactly 16 lowercase hex characters")


def _validate_stage_authorization(
    authorization: Cv1835RuntimeAuthorization, target: str
) -> None:
    _validate_target(target)
    expected = stage_confirmation_token(target)
    if (
        authorization.operation != "stage"
        or authorization.target != target
        or authorization.board_target != ADMITTED_BOARD_TARGET
        or not authorization.allow_nvdata_candidate_write
        or not authorization.acknowledge_external_reinjection_required
        or authorization.confirmation_token != expected
    ):
        raise Cv1835RuntimeRefused("explicit target-bound staging authorization is incomplete")


def _validate_rollback_authorization(
    authorization: Cv1835RuntimeAuthorization, target: str, deployment_id: str
) -> None:
    _validate_target(target)
    _validate_deployment_id(deployment_id)
    expected = rollback_confirmation_token(target, deployment_id)
    if (
        authorization.operation != "rollback"
        or authorization.target != target
        or authorization.board_target != ADMITTED_BOARD_TARGET
        or not authorization.allow_nvdata_candidate_write
        or not authorization.acknowledge_external_reinjection_required
        or authorization.confirmation_token != expected
    ):
        raise Cv1835RuntimeRefused("explicit target-bound rollback authorization is incomplete")


def _validate_reinjection_authorization(
    authorization: Cv1835ReinjectionAuthorization,
    target: str,
    deployment_id: str,
) -> None:
    _validate_target(target)
    _validate_deployment_id(deployment_id)
    expected = reinjection_confirmation_token(target, deployment_id)
    if (
        authorization.operation != "reinject"
        or authorization.target != target
        or authorization.board_target != ADMITTED_BOARD_TARGET
        or authorization.deployment_id != deployment_id
        or not authorization.allow_vendor_overlay_reinjection
        or not authorization.acknowledge_vendor_helper_volatile_mutations
        or not authorization.acknowledge_vendor_miner_may_start
        or not authorization.acknowledge_no_local_boot_hook
        or authorization.confirmation_token != expected
    ):
        raise Cv1835RuntimeRefused(
            "explicit target-bound reinjection authorization is incomplete"
        )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_bundle(bundle_dir: Path) -> _Bundle:
    directory = Path(bundle_dir)
    if directory.is_symlink() or not directory.is_dir():
        raise Cv1835RuntimeRefused("bundle directory must be a regular non-symlink directory")
    directory = directory.resolve(strict=True)
    manifest_path = directory / MANIFEST_NAME
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise Cv1835RuntimeRefused("bundle manifest must be a regular non-symlink file")
    if manifest_path.stat().st_size > MAX_METADATA_BYTES:
        raise Cv1835RuntimeRefused("bundle manifest is oversized")
    with manifest_path.open("rb") as handle:
        manifest_bytes = handle.read(MAX_METADATA_BYTES + 1)
    if len(manifest_bytes) > MAX_METADATA_BYTES:
        raise Cv1835RuntimeRefused("bundle manifest is oversized")
    try:
        manifest = json.loads(manifest_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise Cv1835RuntimeRefused("bundle manifest is invalid JSON") from exc
    entries = _validate_manifest_mapping(manifest)

    files: list[_BundleFile] = []
    expected_names = {MANIFEST_NAME}
    for entry in entries:
        name = entry["name"]
        path = directory / name
        if path.is_symlink() or not path.is_file():
            raise Cv1835RuntimeRefused("bundle payload entries must be regular non-symlink files")
        size = path.stat().st_size
        digest = _sha256_file(path)
        if size != entry["size"] or digest != entry["sha256"]:
            raise Cv1835RuntimeRefused("bundle payload does not match its manifest")
        files.append(_BundleFile(path, name, size, digest, entry["mode"]))
        expected_names.add(name)
    actual_names = {path.name for path in directory.iterdir()}
    if actual_names != expected_names:
        raise Cv1835RuntimeRefused("bundle contains unlisted or missing entries")
    return _Bundle(
        directory=directory,
        manifest_path=manifest_path,
        manifest_bytes=manifest_bytes,
        manifest_sha256=_sha256_bytes(manifest_bytes),
        files=tuple(files),
    )


def _validate_manifest_mapping(manifest: Any) -> list[dict[str, Any]]:
    if not isinstance(manifest, dict):
        raise Cv1835RuntimeRefused("candidate manifest must be an object")
    observed = manifest.get("observed_capabilities")
    if (
        manifest.get("schema") != 1
        or manifest.get("operation_kind") != OPERATION_KIND
        or manifest.get("board_target") != ADMITTED_BOARD_TARGET
        or manifest.get("bundle_state") != "prepared_for_explicit_open_runtime_staging"
        or manifest.get("candidate_target_path") != CANDIDATE_ROOT
        or manifest.get("runtime_candidate_staging_supported") is not True
        or manifest.get("automatic_reinjection_supported") is not False
        or manifest.get("daemon_start_supported") is not False
        or not isinstance(observed, dict)
        or observed.get("source_runtime") != ADMITTED_SOURCE_RUNTIME
        or observed.get("board_target") != ADMITTED_BOARD_TARGET
    ):
        raise Cv1835RuntimeRefused("candidate manifest is outside the admitted evidence scope")
    raw_files = manifest.get("files")
    if not isinstance(raw_files, list) or not 1 <= len(raw_files) <= 2:
        raise Cv1835RuntimeRefused("candidate manifest file list is invalid")
    allowed = {
        "dcentrald": (
            "dcentos-runtime-candidate/dcentrald",
            "0755",
            MAX_RUNTIME_PAYLOAD_BYTES,
        ),
        "dcentos-runtime.json": (
            "dcentos-runtime-candidate/dcentos-runtime.json",
            "0600",
            MAX_RUNTIME_CONFIG_BYTES,
        ),
    }
    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_files:
        if not isinstance(raw, dict) or raw.get("name") not in allowed:
            raise Cv1835RuntimeRefused("candidate manifest contains an unadmitted file")
        name = raw["name"]
        expected_path, expected_mode, max_size = allowed[name]
        if (
            name in seen
            or raw.get("target_relative_path") != expected_path
            or raw.get("mode") != expected_mode
            or not isinstance(raw.get("size"), int)
            or raw["size"] <= 0
            or raw["size"] > max_size
            or not isinstance(raw.get("sha256"), str)
            or not _SHA256_RE.fullmatch(raw["sha256"])
        ):
            raise Cv1835RuntimeRefused("candidate manifest file metadata is invalid")
        seen.add(name)
        entries.append(raw)
    if "dcentrald" not in seen:
        raise Cv1835RuntimeRefused("candidate manifest is missing dcentrald")
    return entries


def _validate_fixed_command(command: str) -> None:
    if any(pattern.search(command) for pattern in _FORBIDDEN_COMMAND_PATTERNS):
        raise AssertionError("CV1835 runtime executor constructed a forbidden command")


async def _require_root_owned_regular_file(
    session: Cv1835RuntimeSession, path: str, *, executable: bool = False
) -> None:
    executable_gate = f" && test -x {path}" if executable else ""
    await _require_success(
        session,
        f"test -f {path} && test ! -L {path} && "
        f'test "$(readlink -f {path})" = {path}{executable_gate}',
        "regular file identity",
    )
    metadata = await _read(
        session, f"stat -c '%u|%g|%h' {path}", "regular file metadata"
    )
    if metadata.strip() != "0|0|1":
        raise Cv1835RuntimeRefused(
            "remote evidence file is not a single-link root-owned regular file"
        )


def _vendor_reinjection_command(deployment_id: str) -> str:
    _validate_deployment_id(deployment_id)
    inner = (
        f"cd /nvdata/anthillos/scripts && "
        f"timeout {VENDOR_REINJECTION_TIMEOUT_SECONDS} ./boot; "
        f"rc=$?; rmdir {LOCK_PATH}; exit $rc"
    )
    # A predictable /tmp log cannot be opened safely with the proven BusyBox
    # shell surface: a check-then-redirect would race a symlink or hardlink.
    # Output is not a proof input, so discard it instead of creating a path.
    command = f"nohup sh -c '{inner}' >/dev/null 2>&1 </dev/null & echo started"
    _validate_fixed_command(command)
    return command


async def _exec(
    session: Cv1835RuntimeSession, command: str, label: str
) -> tuple[int, str]:
    _validate_fixed_command(command)
    try:
        return await session.exec_command(command, timeout=30.0)
    except Exception as exc:
        raise Cv1835RuntimeRemoteError(f"remote {label} transport failed") from exc


async def _read(session: Cv1835RuntimeSession, command: str, label: str) -> str:
    rc, output = await _exec(session, command, label)
    if rc != 0:
        raise Cv1835RuntimeRemoteError(f"remote {label} failed")
    return output


async def _require_success(
    session: Cv1835RuntimeSession, command: str, label: str
) -> None:
    rc, _ = await _exec(session, command, label)
    if rc != 0:
        raise Cv1835RuntimeRemoteError(f"remote {label} failed")


async def _remote_sha256(
    session: Cv1835RuntimeSession, path: str, label: str
) -> str:
    output = await _read(session, f"sha256sum {path}", label)
    observed = output.strip().split()[0] if output.strip() else ""
    if not _SHA256_RE.fullmatch(observed):
        raise Cv1835RuntimeRefused("remote SHA256 result is invalid")
    return observed


async def _path_exists(session: Cv1835RuntimeSession, path: str) -> bool:
    output = await _read(
        session,
        f"if test -e {path} || test -L {path}; then echo present; else echo absent; fi",
        "path presence check",
    )
    observed = output.strip()
    if observed not in {"present", "absent"}:
        raise Cv1835RuntimeRemoteError("remote path presence result is invalid")
    return observed == "present"


async def _acquire_lock(session: Cv1835RuntimeSession) -> None:
    rc, _ = await _exec(
        session, f"mkdir -m 700 {LOCK_PATH}", "transaction lock"
    )
    if rc == 0:
        return
    if await _path_exists(session, LOCK_PATH):
        raise Cv1835RuntimeRefused("remote transaction lock is already held")
    raise Cv1835RuntimeRemoteError("remote transaction lock failed")


async def _release_lock(session: Cv1835RuntimeSession) -> None:
    await _require_success(session, f"rmdir {LOCK_PATH}", "transaction lock release")


def _deployment_record(deployment_id: str, bundle: _Bundle) -> bytes:
    record = {
        "schema": 1,
        "deployment_id": deployment_id,
        "board_target": ADMITTED_BOARD_TARGET,
        "source_runtime": ADMITTED_SOURCE_RUNTIME,
        "manifest_sha256": bundle.manifest_sha256,
        "proof_scope": RUNTIME_PROOF_SCOPE,
        "external_reinjection_required": True,
        "payload_started": False,
    }
    return (json.dumps(record, indent=2, sort_keys=True) + "\n").encode("utf-8")


async def _read_metadata_json(
    session: Cv1835RuntimeSession, path: str, label: str
) -> tuple[dict[str, Any], bytes]:
    size_text = await _read(session, f"wc -c < {path}", f"{label} size")
    try:
        size = int(size_text.strip())
    except ValueError as exc:
        raise Cv1835RuntimeRefused(f"remote {label} size is invalid") from exc
    if size <= 0 or size > MAX_METADATA_BYTES:
        raise Cv1835RuntimeRefused(f"remote {label} size is outside bounds")
    raw_text = await _read(session, f"head -c {size} {path}", label)
    raw = raw_text.encode("utf-8")
    if len(raw) != size:
        raise Cv1835RuntimeRefused(f"remote {label} readback size mismatch")
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise Cv1835RuntimeRefused(f"remote {label} is invalid JSON") from exc
    if not isinstance(value, dict):
        raise Cv1835RuntimeRefused(f"remote {label} must be an object")
    return value, raw


async def _snapshot_managed_candidate(
    session: Cv1835RuntimeSession, path: str, expected_id: str | None = None
) -> str:
    await _require_success(
        session,
        f"test -d {path} && test ! -L {path} && "
        f"test \"$(readlink -f {path})\" = {path}",
        "managed candidate path identity",
    )
    manifest, manifest_raw = await _read_metadata_json(
        session, f"{path}/{MANIFEST_NAME}", "candidate manifest"
    )
    entries = _validate_manifest_mapping(manifest)
    record, _ = await _read_metadata_json(
        session, f"{path}/{DEPLOYMENT_NAME}", "deployment record"
    )
    deployment_id = record.get("deployment_id")
    if (
        record.get("schema") != 1
        or not isinstance(deployment_id, str)
        or not _ID_RE.fullmatch(deployment_id)
        or record.get("board_target") != ADMITTED_BOARD_TARGET
        or record.get("source_runtime") != ADMITTED_SOURCE_RUNTIME
        or record.get("manifest_sha256") != _sha256_bytes(manifest_raw)
        or record.get("external_reinjection_required") is not True
        or record.get("payload_started") is not False
        or (expected_id is not None and deployment_id != expected_id)
    ):
        raise Cv1835RuntimeRefused("remote deployment record is outside the managed scope")
    for entry in entries:
        remote_path = f"{path}/{entry['name']}"
        observed = await _remote_sha256(session, remote_path, "candidate payload readback")
        if observed != entry["sha256"]:
            raise Cv1835RuntimeRefused("remote candidate payload hash mismatch")
        stat_text = await _read(
            session, f"stat -c '%s|%a' {remote_path}", "candidate payload metadata"
        )
        if stat_text.strip() != f"{entry['size']}|{entry['mode'].lstrip('0')}":
            raise Cv1835RuntimeRefused("remote candidate payload metadata mismatch")
    return deployment_id


async def _verify_vendor_hashes(session: Cv1835RuntimeSession) -> None:
    for path, expected in _VENDOR_HASHES.items():
        if await _remote_sha256(session, path, "vendor evidence preservation") != expected:
            raise Cv1835RuntimeRefused("vendor evidence changed during candidate transaction")


async def _automatic_stage_rollback(
    *,
    session: Cv1835RuntimeSession,
    deployment_id: str,
    backup_path: str,
    failed_path: str,
    prior_preserved: bool,
    published: bool,
) -> None:
    if published and await _path_exists(session, CANDIDATE_ROOT):
        await _require_success(
            session,
            f"mv {CANDIDATE_ROOT} {failed_path}",
            "failed publication preservation",
        )
    if prior_preserved:
        await _require_success(
            session, f"mv {backup_path} {CANDIDATE_ROOT}", "automatic backup restoration"
        )
        await _snapshot_managed_candidate(session, CANDIDATE_ROOT)
    elif await _path_exists(session, CANDIDATE_ROOT):
        raise Cv1835RuntimeRemoteError("automatic rollback could not withdraw new candidate")
    await _require_success(session, "sync", "automatic rollback synchronization")


__all__ = [
    "CANDIDATE_ROOT",
    "EXPECTED_FW_INFO_SHA256",
    "EXPECTED_SUBTYPE_SHA256",
    "Cv1835ReinjectionAuthorization",
    "Cv1835ReinjectionPreflight",
    "Cv1835ReinjectionResult",
    "Cv1835ReinjectionTrigger",
    "Cv1835RuntimeAuthorization",
    "Cv1835RuntimePreflight",
    "Cv1835RuntimeRefused",
    "Cv1835RuntimeRemoteError",
    "Cv1835RuntimeResult",
    "Cv1835RuntimeSession",
    "plan_cv1835_external_reinjection",
    "plan_cv1835_runtime_staging",
    "preflight_cv1835_open_runtime",
    "preflight_cv1835_reinjection_state",
    "reinjection_confirmation_token",
    "result_as_dict",
    "rollback_confirmation_token",
    "rollback_cv1835_runtime_candidate",
    "stage_confirmation_token",
    "stage_cv1835_runtime_candidate",
    "trigger_cv1835_external_reinjection",
    "verify_cv1835_external_reinjection",
]
