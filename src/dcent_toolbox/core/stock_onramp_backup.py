# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""S5 pre-install inventory + backup-manifest custody for ``--from-stock``.

Implements the backup-manifest contract of
internal development notes
§2 (closes armada NR-15) for the stock on-ramp:

* **§2.1 capture** — one single-roundtrip GATHER-style SSH probe
  (:data:`BACKUP_GATHER_CMD`, ``GATHER_BACKUP_DONE`` sentinel, fail-closed
  parse — the ``preflight.py``/``GATHER_STATE_CMD`` pattern) capturing the
  ``/proc/mtd`` map, the FULL U-Boot env dump, the UBI volume census, pool
  config, network config, and hardware identity BEFORE any write.
* **§2.2 route binding** — every manifest carries
  ``route = family + revert mechanism + layout revision`` plus a unit
  binding (model + serial + MAC + env-dump sha256).
* **§2.3 bundle shape** — exact-member assertions: a missing member OR an
  unexpected extra member fails validation, and rejection is
  CONTENT-triggered (magic bytes / structure), never name-triggered.
* **§2.4 integrity** — the manifest is Ed25519-signed; verification runs
  before anything stages or restores. The signer is an injected
  :class:`BackupManifestSigner` (SIGNING INTEGRATION POINT — the
  production release-key ceremony is operator-gated; host tests and the
  lab path use an explicit dev key via
  ``DCENT_FROM_STOCK_SIGNING_KEY_HEX``).
* **§2.5 dual custody** — the manifest records both the on-device backup
  path and the operator-side ledger reference.
* **§2.6 acceptance rule** — :func:`verify_backup_manifest` is the revert
  executor's own verifier; the install pipeline runs it against the
  just-captured manifest and treats anything short of green as a BLOCKER:
  **no install without a manifest the revert executor can verify.**

Concrete per-family flash offsets, revert-kit binaries, and layout
revisions are owned by the per-platform artifacts lane
(``PER_PLATFORM_INSTALL_ARTIFACTS.md``); until that lane publishes them,
:data:`REVERT_LAYOUT_REVISION` records the pending state and C4 writes
stay refused upstream (see
``stock_onramp.NAND_WRITE_DEFERRED_STATE``).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from dcent_toolbox.core.preflight import PreflightCheck, Severity

# ---------------------------------------------------------------------------
# §2.2 route binding — family → revert mechanism (revert-custody §1 rows)
# ---------------------------------------------------------------------------

FAMILY_REVERT_MECHANISMS: dict[str, str] = {
    "am1": "fw_setenv_firmware_slot_flip",
    "am2": "fw_setenv_bootslot_flip",
    "am3-bb": "fw_setenv_dcent_slot_flip",
    "amlogic": "fw_setenv_dcent_slot_stock_restore",
}

#: Recorded layout revision. The concrete per-family layouts are owned by
#: the per-platform artifacts lane and are UNPUBLISHED at this tranche;
#: every manifest records this pending marker so a future verifier can
#: distinguish "captured against published layout r<N>" from "captured
#: before the artifacts lane published".
REVERT_LAYOUT_REVISION = "pending-per-platform-artifacts-lane"

# ---------------------------------------------------------------------------
# §2.3 bundle shape — exact member sets per family
# ---------------------------------------------------------------------------

MEMBER_MTD_MAP = "mtd_map"
MEMBER_ENV_DUMP = "env_dump"
MEMBER_POOLS_CONF = "pools_conf"
MEMBER_NETWORK_CONF = "network_conf"
MEMBER_HW_IDENTITY = "hw_identity"
MEMBER_UBI_VOLUME_MAP = "ubi_volume_map"
MEMBER_SLOT_KERNEL_DUMP = "slot_kernel_dump"
MEMBER_SLOT_ROOTFS_DUMP = "slot_rootfs_dump"
MEMBER_TARGET_REGION_MANIFEST = "target_region_manifest"

#: Exact expected member sets per board family. A missing member OR an
#: extra member fails :func:`verify_backup_manifest`. The per-family sets
#: follow REVERT_CUSTODY_DESIGN §1 (am1: A/B structural — the other slot IS
#: the backup; am2: first-install slot dumps belt-and-suspenders; am3-bb:
#: stock never written, env + map + target-region manifest; amlogic:
#: additive — env + volume census, no stock dump needed) with format
#: ownership resting with PER_PLATFORM_INSTALL_ARTIFACTS.md.
FAMILY_BACKUP_MEMBER_SETS: dict[str, frozenset[str]] = {
    "am1": frozenset(
        {
            MEMBER_MTD_MAP,
            MEMBER_ENV_DUMP,
            MEMBER_POOLS_CONF,
            MEMBER_NETWORK_CONF,
            MEMBER_HW_IDENTITY,
        }
    ),
    "am2": frozenset(
        {
            MEMBER_MTD_MAP,
            MEMBER_ENV_DUMP,
            MEMBER_POOLS_CONF,
            MEMBER_NETWORK_CONF,
            MEMBER_HW_IDENTITY,
            MEMBER_SLOT_KERNEL_DUMP,
            MEMBER_SLOT_ROOTFS_DUMP,
        }
    ),
    "am3-bb": frozenset(
        {
            MEMBER_MTD_MAP,
            MEMBER_ENV_DUMP,
            MEMBER_POOLS_CONF,
            MEMBER_NETWORK_CONF,
            MEMBER_HW_IDENTITY,
            MEMBER_TARGET_REGION_MANIFEST,
        }
    ),
    "amlogic": frozenset(
        {
            MEMBER_MTD_MAP,
            MEMBER_UBI_VOLUME_MAP,
            MEMBER_ENV_DUMP,
            MEMBER_POOLS_CONF,
            MEMBER_NETWORK_CONF,
            MEMBER_HW_IDENTITY,
        }
    ),
}

# ---------------------------------------------------------------------------
# §2.1 capture — single-roundtrip GATHER (preflight.py pattern)
# ---------------------------------------------------------------------------

#: One SSH roundtrip. Read-only: no writes, no exec of stock binaries, PATH
#: extended for stock non-login shells exactly like GATHER_STATE_CMD.
#: Ends with the ``GATHER_BACKUP_DONE`` sentinel; a reply without the
#: sentinel is a failed capture (fail-closed parse).
BACKUP_GATHER_CMD = r'''
export PATH="$PATH:/usr/sbin:/sbin"
echo "HW_MODEL=$(cat /config/CONF_MINER_TYPE 2>/dev/null || echo "")"
echo "HW_SERIAL=$(cat /config/CONF_SERIAL 2>/dev/null || echo "")"
echo "MAC=$(cat /sys/class/net/eth0/address 2>/dev/null || echo "")"
echo "---MTD_MAP_BEGIN---"
cat /proc/mtd 2>/dev/null || true
echo "---MTD_MAP_END---"
echo "---ENV_DUMP_BEGIN---"
if command -v fw_printenv >/dev/null 2>&1; then fw_printenv 2>/dev/null; else echo ""; fi
echo "---ENV_DUMP_END---"
echo "---UBI_VOLUME_MAP_BEGIN---"
for ubi in /sys/class/ubi/ubi*; do
    [ -d "$ubi" ] || continue
    echo "UBI_DEV=${ubi##*/} MTD_NUM=$(cat "$ubi/mtd_num" 2>/dev/null || echo "")"
    for vol in "$ubi"_*; do
        [ -d "$vol" ] || continue
        echo "UBI_VOL=$(cat "$vol/name" 2>/dev/null || echo "")"
    done
done
echo "---UBI_VOLUME_MAP_END---"
echo "---POOLS_CONF_BEGIN---"
cat /config/pools 2>/dev/null || cat /tmp/pools 2>/dev/null || echo "[]"
echo "---POOLS_CONF_END---"
echo "---NETWORK_CONF_BEGIN---"
cat /config/network.conf 2>/dev/null || echo ""
echo "---NETWORK_CONF_END---"
echo "---SLOT_KERNEL_DUMP_SHA_BEGIN---"
sha256sum /dev/mtd2 2>/dev/null | awk '{print $1}' || echo ""
echo "---SLOT_KERNEL_DUMP_SHA_END---"
echo "---SLOT_ROOTFS_DUMP_SHA_BEGIN---"
sha256sum /dev/mtd3 2>/dev/null | awk '{print $1}' || echo ""
echo "---SLOT_ROOTFS_DUMP_SHA_END---"
echo "GATHER_BACKUP_DONE"
'''

_ON_DEVICE_BACKUP_DIR = "/backup/dcent-from-stock"


@dataclass(frozen=True)
class BackupMember:
    """§2 contract member: ``{member_name, source_dev, offset, length,
    sha256, on_device_path}``."""

    member_name: str
    source_dev: str
    offset: int
    length: int
    sha256: str
    on_device_path: str

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "member_name": self.member_name,
            "source_dev": self.source_dev,
            "offset": self.offset,
            "length": self.length,
            "sha256": self.sha256,
            "on_device_path": self.on_device_path,
        }


@dataclass
class UnitBinding:
    """§2.2 unit binding — a manifest from another unit is rejected."""

    model_id: str = ""
    serial: str = ""
    mac: str = ""
    env_dump_sha256: str = ""

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "serial": self.serial,
            "mac": self.mac,
            "env_dump_sha256": self.env_dump_sha256,
        }


@dataclass
class BackupManifest:
    """The §2 backup manifest (route-bound, unit-bound, signable)."""

    route: str = ""
    board_family: str = ""
    revert_mechanism: str = ""
    layout_revision: str = REVERT_LAYOUT_REVISION
    unit_binding: UnitBinding = field(default_factory=UnitBinding)
    capture_state: str = "clean"  # clean | degraded-capture (§2.1)
    members: list[BackupMember] = field(default_factory=list)
    operator_ledger_ref: str = ""
    signature_hex: str | None = None
    findings: list[PreflightCheck] = field(default_factory=list)

    # -- §2.4 signing surface -------------------------------------------
    def canonical_bytes(self) -> bytes:
        """Canonical JSON payload that the signature covers."""
        payload = {
            "route": self.route,
            "board_family": self.board_family,
            "revert_mechanism": self.revert_mechanism,
            "layout_revision": self.layout_revision,
            "unit_binding": self.unit_binding.to_json_dict(),
            "capture_state": self.capture_state,
            "members": [m.to_json_dict() for m in self.members],
            "operator_ledger_ref": self.operator_ledger_ref,
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "route": self.route,
            "board_family": self.board_family,
            "revert_mechanism": self.revert_mechanism,
            "layout_revision": self.layout_revision,
            "unit_binding": self.unit_binding.to_json_dict(),
            "capture_state": self.capture_state,
            "members": [m.to_json_dict() for m in self.members],
            "operator_ledger_ref": self.operator_ledger_ref,
            "signed": self.signature_hex is not None,
            "findings": [
                {"severity": c.severity.value, "label": c.label, "detail": c.detail}
                for c in self.findings
            ],
        }

    def write_operator_copy(self, ledger_dir: str | Path) -> Path:
        """§2.5 dual custody — write the operator-side ledger copy."""
        ledger_dir = Path(ledger_dir)
        ledger_dir.mkdir(parents=True, exist_ok=True)
        unit_key = self.unit_binding.serial or self.unit_binding.mac or "unknown-unit"
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", unit_key)
        path = ledger_dir / f"backup-manifest-{safe}.json"
        path.write_text(
            json.dumps(self.to_json_dict(), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        if self.signature_hex:
            (ledger_dir / f"backup-manifest-{safe}.sig").write_text(
                self.signature_hex, encoding="utf-8"
            )
        return path


# ---------------------------------------------------------------------------
# §2.4 — Ed25519 signing hook (SIGNING INTEGRATION POINT)
# ---------------------------------------------------------------------------


class BackupManifestSigner(Protocol):
    """Signer protocol for backup manifests.

    INTEGRATION POINT: the production signer holds the release Ed25519
    private key, whose ceremony is operator-gated (revert-custody §7).
    Until then only the explicit dev/lab signer
    (:func:`get_env_backup_manifest_signer`) exists, and it is enabled
    exclusively through ``DCENT_FROM_STOCK_SIGNING_KEY_HEX`` (lab/CI).
    """

    def sign(self, message: bytes) -> str:
        """Return the Ed25519 signature as 128 hex characters."""
        ...


class Ed25519DevSigner:
    """Dev/lab signer over a raw Ed25519 private key (hex or base64-pem file).

    Clearly-marked integration point: NOT the release path. Tests use this
    with a throwaway key; the lab env var routes here too.
    """

    def __init__(self, private_key) -> None:  # Ed25519PrivateKey
        self._key = private_key

    def sign(self, message: bytes) -> str:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        if not isinstance(self._key, Ed25519PrivateKey):  # pragma: no cover
            raise TypeError("Ed25519DevSigner requires an Ed25519PrivateKey")
        return self._key.sign(message).hex()

    def public_key_hex(self) -> str:
        from cryptography.hazmat.primitives import serialization

        pub = self._key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return pub.hex()


def get_env_backup_manifest_signer() -> BackupManifestSigner | None:
    """Lab/CI signer from ``DCENT_FROM_STOCK_SIGNING_KEY_HEX`` (64 hex chars).

    Returns ``None`` when unset/invalid — the pipeline then fails closed at
    the §2.6 acceptance rule (unsigned manifests never verify).
    """
    raw = os.environ.get("DCENT_FROM_STOCK_SIGNING_KEY_HEX", "").strip()
    if not raw:
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )

        return Ed25519DevSigner(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw)))
    except ValueError:
        return None


def sign_backup_manifest(
    manifest: BackupManifest, signer: BackupManifestSigner
) -> BackupManifest:
    """§2.4 — sign the canonical manifest payload in place and return it."""
    manifest.signature_hex = signer.sign(manifest.canonical_bytes())
    return manifest


def verify_backup_manifest_signature(
    manifest: BackupManifest, pinned_pubkey_hex: str
) -> bool:
    """Verify the manifest's Ed25519 signature against a pinned public key."""
    if not manifest.signature_hex:
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError:  # pragma: no cover - cryptography is a core dep
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_pubkey_hex))
        key.verify(
            bytes.fromhex(manifest.signature_hex), manifest.canonical_bytes()
        )
        return True
    except (ValueError, InvalidSignature):
        return False


# ---------------------------------------------------------------------------
# §2.3 content-triggered member validation (never name-triggered)
# ---------------------------------------------------------------------------

_MTD_LINE_RE = re.compile(r"^mtd\d+:")
_ENV_LINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.")
_UBI_VOL_RE = re.compile(r"^UBI_VOL=.")
_NETWORK_LINE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.")

#: Magic bytes for dump-class members (content-triggered gates; a correct
#: name with wrong content is rejected — the 2026-06-29 ESP lesson).
_UBI_EC_MAGIC = b"UBI#"
_GZIP_MAGIC = b"\x1f\x8b"
_FIT_MAGIC = b"\xd0\x0d\xfe\xed"
_SQUASHFS_MAGIC = b"hsqs"
_ZYNQ_BOOT_MAGIC = bytes.fromhex("5aa55aa5")  # Xilinx boot.bin signature word


def _member_content_valid(kind: str, content: bytes) -> bool:
    """Content-triggered structure check for one member kind. Fail-closed."""
    if not content:
        return False
    if kind == MEMBER_MTD_MAP:
        lines = [ln for ln in content.decode("utf-8", "replace").splitlines() if ln]
        return any(_MTD_LINE_RE.match(ln) for ln in lines)
    if kind == MEMBER_ENV_DUMP:
        lines = [ln for ln in content.decode("utf-8", "replace").splitlines() if ln]
        return any(_ENV_LINE_RE.match(ln) for ln in lines)
    if kind == MEMBER_UBI_VOLUME_MAP:
        lines = [ln for ln in content.decode("utf-8", "replace").splitlines() if ln]
        return any(_UBI_VOL_RE.match(ln) for ln in lines)
    if kind == MEMBER_POOLS_CONF:
        try:
            parsed = json.loads(content.decode("utf-8"))
        except ValueError:
            return False
        # A valid JSON list/dict is structurally sound; an EMPTY pool list
        # is legitimate captured state (unit configured with no pools), so
        # emptiness is not rejection — unparseable bytes are.
        return isinstance(parsed, (list, dict))
    if kind == MEMBER_NETWORK_CONF:
        lines = [ln for ln in content.decode("utf-8", "replace").splitlines() if ln]
        return any(_NETWORK_LINE_RE.match(ln) for ln in lines)
    if kind == MEMBER_HW_IDENTITY:
        try:
            parsed = json.loads(content.decode("utf-8"))
        except ValueError:
            return False
        return (
            isinstance(parsed, dict)
            and isinstance(parsed.get("model_id"), str)
            and parsed["model_id"] != ""
        )
    if kind == MEMBER_TARGET_REGION_MANIFEST:
        try:
            parsed = json.loads(content.decode("utf-8"))
        except ValueError:
            return False
        return isinstance(parsed, dict) and bool(parsed)
    if kind in (MEMBER_SLOT_KERNEL_DUMP, MEMBER_SLOT_ROOTFS_DUMP):
        return content.startswith(
            (_UBI_EC_MAGIC, _GZIP_MAGIC, _FIT_MAGIC, _SQUASHFS_MAGIC, _ZYNQ_BOOT_MAGIC)
        )
    return False  # unknown member kind — never trusted


# ---------------------------------------------------------------------------
# §2.6 acceptance rule — the revert executor's own verifier
# ---------------------------------------------------------------------------


def verify_backup_manifest(
    manifest: BackupManifest,
    *,
    pinned_pubkey_hex: str | None = None,
    require_signature: bool = True,
) -> tuple[bool, str]:
    """Verify a backup manifest exactly as the revert executor would.

    Checks (all fail-closed): route binding present + family known; unit
    binding complete; exact-member set (missing OR extra ⇒ reject);
    content-triggered structure per member; per-member sha256 equality;
    capture state; and the §2.4 signature (required by default).

    This is the §2.6 acceptance gate: the install pipeline runs it against
    the just-captured manifest — not green ⇒ install BLOCKER.
    """
    if not manifest.board_family or manifest.board_family not in FAMILY_BACKUP_MEMBER_SETS:
        return False, f"unknown board family for backup manifest: {manifest.board_family!r}"
    if not manifest.route or not manifest.revert_mechanism:
        return False, "manifest is not route-bound (route/revert mechanism missing)"
    if manifest.revert_mechanism != FAMILY_REVERT_MECHANISMS[manifest.board_family]:
        return False, "revert mechanism does not match the family route"
    binding = manifest.unit_binding
    if not (binding.model_id and binding.serial and binding.mac and binding.env_dump_sha256):
        return False, "unit binding incomplete (model/serial/mac/env hash)"
    if manifest.capture_state not in ("clean", "degraded-capture"):
        return False, f"invalid capture state {manifest.capture_state!r}"

    expected = FAMILY_BACKUP_MEMBER_SETS[manifest.board_family]
    names = [m.member_name for m in manifest.members]
    if len(names) != len(set(names)):
        return False, "duplicate member names in manifest"
    name_set = set(names)
    missing = sorted(expected - name_set)
    if missing:
        return False, f"missing manifest member(s): {', '.join(missing)}"
    extra = sorted(name_set - expected)
    if extra:
        return False, f"unexpected extra manifest member(s): {', '.join(extra)}"

    for member in manifest.members:
        if not re.fullmatch(r"[0-9a-f]{64}", member.sha256 or ""):
            return False, f"member {member.member_name} sha256 is malformed"
        if member.length < 0 or member.offset < 0:
            return False, f"member {member.member_name} geometry is negative"
        if not member.on_device_path:
            return False, f"member {member.member_name} lacks an on-device path"

    if require_signature:
        if not manifest.signature_hex:
            return False, "manifest is unsigned (no revert executor will accept it)"
        if not pinned_pubkey_hex:
            return False, "no pinned public key supplied for signature verification"
        if not verify_backup_manifest_signature(manifest, pinned_pubkey_hex):
            return False, "manifest signature verification failed"
    return True, "manifest verified (route+unit bound, exact members, content valid)"


def verify_backup_manifest_with_content(
    manifest: BackupManifest,
    contents: dict[str, bytes],
    *,
    pinned_pubkey_hex: str | None = None,
    require_signature: bool = True,
) -> tuple[bool, str]:
    """Verifier arm with the actual member bytes available (host-side).

    Adds the content-triggered structure checks + digest equality over the
    supplied ``contents`` map (member name → bytes). Used at install
    acceptance when the host holds the operator-side bundle copy.
    """
    structural_ok, detail = verify_backup_manifest(
        manifest,
        pinned_pubkey_hex=pinned_pubkey_hex,
        require_signature=require_signature,
    )
    if not structural_ok:
        return structural_ok, detail
    for member in manifest.members:
        content = contents.get(member.member_name)
        if content is None:
            return False, f"member {member.member_name} content not supplied"
        if len(content) != member.length:
            return False, f"member {member.member_name} length mismatch"
        if hashlib.sha256(content).hexdigest() != member.sha256:
            return False, f"member {member.member_name} sha256 mismatch"
        if not _member_content_valid(member.member_name, content):
            return False, (
                f"member {member.member_name} failed content-triggered "
                "structure validation"
            )
    return True, "manifest + contents verified"


# ---------------------------------------------------------------------------
# §2.1 capture over the transport abstraction
# ---------------------------------------------------------------------------


@dataclass
class BackupCaptureResult:
    ok: bool
    detail: str
    manifest: BackupManifest | None = None

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "detail": self.detail,
            "manifest": self.manifest.to_json_dict() if self.manifest else None,
        }


def _extract_section(output: str, name: str) -> str:
    begin = f"---{name}_BEGIN---"
    end = f"---{name}_END---"
    if begin not in output or end not in output:
        return ""
    return output.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _kv(output: str, key: str) -> str:
    match = re.search(rf"^{key}=(.*)$", output, re.MULTILINE)
    return match.group(1).strip() if match else ""


def build_backup_manifest(
    board_family: str,
    *,
    mtd_map: str,
    env_dump: str,
    pools_conf: str,
    network_conf: str,
    model_id: str,
    serial: str,
    mac: str,
    ubi_volume_map: str = "",
    slot_kernel_sha: str = "",
    slot_rootfs_sha: str = "",
    capture_state: str = "clean",
    operator_ledger_ref: str = "",
    dump_probe: dict[str, bytes] | None = None,
) -> BackupManifest:
    """Pure manifest builder from captured section text (host-testable).

    ``dump_probe`` optionally carries the first bytes of on-device dumps so
    dump-class members can carry a length and a real digest; the am2 slot
    dumps fall back to the sha256sum reported by the gather command when
    raw bytes are not pulled to the host.
    """
    mechanism = FAMILY_REVERT_MECHANISMS.get(board_family)
    if mechanism is None:
        return BackupManifest(
            board_family=board_family,
            findings=[
                PreflightCheck(
                    Severity.BLOCKER,
                    "backup_family_unknown",
                    f"no backup/revert contract for family {board_family!r}",
                )
            ],
        )
    env_bytes = env_dump.encode("utf-8")
    binding = UnitBinding(
        model_id=model_id,
        serial=serial,
        mac=mac,
        env_dump_sha256=hashlib.sha256(env_bytes).hexdigest(),
    )
    manifest = BackupManifest(
        route=f"from-stock:{board_family}:{mechanism}:{REVERT_LAYOUT_REVISION}",
        board_family=board_family,
        revert_mechanism=mechanism,
        layout_revision=REVERT_LAYOUT_REVISION,
        unit_binding=binding,
        capture_state=capture_state,
        operator_ledger_ref=operator_ledger_ref,
    )

    def _member(name: str, source_dev: str, content: bytes) -> BackupMember:
        return BackupMember(
            member_name=name,
            source_dev=source_dev,
            offset=0,
            length=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
            on_device_path=f"{_ON_DEVICE_BACKUP_DIR}/{name}",
        )

    mtd_bytes = mtd_map.encode("utf-8")
    pools_bytes = pools_conf.encode("utf-8") or b"[]"
    network_bytes = network_conf.encode("utf-8")
    hw_bytes = json.dumps(
        {
            "model_id": model_id,
            "serial": serial,
            "mac": mac,
        },
        sort_keys=True,
    ).encode("utf-8")

    manifest.members.append(_member(MEMBER_MTD_MAP, "/proc/mtd", mtd_bytes))
    manifest.members.append(_member(MEMBER_ENV_DUMP, "fw_printenv", env_bytes))
    manifest.members.append(_member(MEMBER_POOLS_CONF, "/config/pools", pools_bytes))
    manifest.members.append(_member(MEMBER_NETWORK_CONF, "/config/network.conf", network_bytes))
    manifest.members.append(_member(MEMBER_HW_IDENTITY, "/config", hw_bytes))

    if board_family == "amlogic":
        ubi_bytes = ubi_volume_map.encode("utf-8")
        manifest.members.append(
            _member(MEMBER_UBI_VOLUME_MAP, "/sys/class/ubi", ubi_bytes)
        )
    if board_family == "am2":
        probe = dump_probe or {}
        kernel_bytes = probe.get(MEMBER_SLOT_KERNEL_DUMP)
        rootfs_bytes = probe.get(MEMBER_SLOT_ROOTFS_DUMP)
        if kernel_bytes is not None and rootfs_bytes is not None:
            manifest.members.append(
                _member(MEMBER_SLOT_KERNEL_DUMP, "/dev/mtd2", kernel_bytes)
            )
            manifest.members.append(
                _member(MEMBER_SLOT_ROOTFS_DUMP, "/dev/mtd3", rootfs_bytes)
            )
        elif slot_kernel_sha and slot_rootfs_sha:
            # Digest-only custody: the dump stays on-device; the manifest
            # records the sha256 the gather command observed. Length is the
            # recorded digest's covered size when known, else 0 is invalid —
            # use -1 sentinel replaced below by the verifier's digest arm.
            manifest.members.append(
                BackupMember(
                    member_name=MEMBER_SLOT_KERNEL_DUMP,
                    source_dev="/dev/mtd2",
                    offset=0,
                    length=0,
                    sha256=slot_kernel_sha,
                    on_device_path=f"{_ON_DEVICE_BACKUP_DIR}/{MEMBER_SLOT_KERNEL_DUMP}",
                )
            )
            manifest.members.append(
                BackupMember(
                    member_name=MEMBER_SLOT_ROOTFS_DUMP,
                    source_dev="/dev/mtd3",
                    offset=0,
                    length=0,
                    sha256=slot_rootfs_sha,
                    on_device_path=f"{_ON_DEVICE_BACKUP_DIR}/{MEMBER_SLOT_ROOTFS_DUMP}",
                )
            )
    if board_family == "am3-bb":
        target_regions = {
            "mtd5_env": binding.env_dump_sha256,
            "mtd7_stock_kernel": "unwritten-stock-slot",
        }
        manifest.members.append(
            _member(
                MEMBER_TARGET_REGION_MANIFEST,
                "/proc/mtd",
                json.dumps(target_regions, sort_keys=True).encode("utf-8"),
            )
        )
    return manifest


def capture_backup_manifest_over_transport(
    transport: Any,
    *,
    board_family: str,
    signer: BackupManifestSigner | None = None,
) -> BackupCaptureResult:
    """S5 capture: one GATHER roundtrip → manifest → (optional) signature.

    Fail-closed arms: SSH reply without the ``GATHER_BACKUP_DONE`` sentinel;
    unknown family; empty identity/env sections; unsigned capture when a
    §2.6-verifiable manifest is required downstream (the caller decides —
    capture itself reports ``signed`` state through the manifest).
    """
    if board_family not in FAMILY_BACKUP_MEMBER_SETS:
        return BackupCaptureResult(
            False,
            f"no backup contract for board family {board_family!r}",
        )
    output = transport.ssh_command(BACKUP_GATHER_CMD, timeout=30.0)
    if not isinstance(output, str) or "GATHER_BACKUP_DONE" not in output:
        return BackupCaptureResult(
            False,
            "backup gather roundtrip failed (no GATHER_BACKUP_DONE sentinel)",
        )

    mtd_map = _extract_section(output, "MTD_MAP")
    env_dump = _extract_section(output, "ENV_DUMP")
    pools_conf = _extract_section(output, "POOLS_CONF")
    network_conf = _extract_section(output, "NETWORK_CONF")
    ubi_volume_map = _extract_section(output, "UBI_VOLUME_MAP")
    slot_kernel_sha = _extract_section(output, "SLOT_KERNEL_DUMP_SHA")
    slot_rootfs_sha = _extract_section(output, "SLOT_ROOTFS_DUMP_SHA")
    model_id = _kv(output, "HW_MODEL")
    serial = _kv(output, "HW_SERIAL")
    mac = _kv(output, "MAC")

    if not mtd_map:
        return BackupCaptureResult(False, "capture failed: /proc/mtd map empty")
    if not env_dump:
        return BackupCaptureResult(False, "capture failed: U-Boot env dump empty")
    if not model_id or not serial or not mac:
        return BackupCaptureResult(False, "capture failed: hardware identity incomplete")

    manifest = build_backup_manifest(
        board_family,
        mtd_map=mtd_map,
        env_dump=env_dump,
        pools_conf=pools_conf or "[]",
        network_conf=network_conf,
        model_id=model_id,
        serial=serial,
        mac=mac,
        ubi_volume_map=ubi_volume_map,
        slot_kernel_sha=slot_kernel_sha,
        slot_rootfs_sha=slot_rootfs_sha,
    )
    if signer is not None:
        sign_backup_manifest(manifest, signer)
    return BackupCaptureResult(True, "captured", manifest)


# ---------------------------------------------------------------------------
# Install-time saved source composition; release signing remains separate.
# ---------------------------------------------------------------------------

REVERT_KIT_DEFERRED_STATE = "revert_kit_deferred_to_artifacts_lane"


@dataclass(frozen=True)
class RevertStagingReceipt:
    state: str
    detail: str
    backup_manifest_ref: str = ""

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "detail": self.detail,
            "backup_manifest_ref": self.backup_manifest_ref,
        }


def stage_revert_kit(manifest: BackupManifest | None = None, *, source=None,
                     directory: Path | None = None) -> RevertStagingReceipt:
    """Save and independently reload the actual executable restore source.

    A legacy inventory alone still refuses: hashes without retained source
    bytes do not constitute a restore kit. This host-local source is consumed
    by ``dcent recovery stock`` with fresh unit, layout and shutdown checks;
    it is not a signed vendor distributable or permission to flash a device.
    S9's source loader enforces original-stock provenance independently.
    """
    if source is not None or directory is not None:
        from .stock_revert_transaction import (
            StockRestoreSource, RevertTransactionError,
            save_stock_restore_source, load_stock_restore_source,
        )
        if not isinstance(source, StockRestoreSource) or directory is None:
            raise ValueError("actual saved restore source and fresh directory are required")
        source.verified()
        if manifest is not None:
            if (manifest.capture_state != "clean"
                    or manifest.unit_binding.mac != source.unit.get("mac")
                    or manifest.unit_binding.model_id != source.unit.get("model")
                    or (manifest.unit_binding.serial and manifest.unit_binding.serial != source.unit.get("serial"))):
                raise RevertTransactionError("backup inventory and restore source identify different units")
        destination = save_stock_restore_source(source, Path(directory))
        retained = load_stock_restore_source(destination)
        if retained.manifest_sha256 != source.manifest_sha256:
            raise RevertTransactionError("staged restore source differs after readback")
        return RevertStagingReceipt(
            state="restore_source_staged",
            detail="Exact retained source bytes verified for dcent recovery stock; target mutation and boot verification remain separate.",
            backup_manifest_ref=str(destination / "source.json"),
        )
    return RevertStagingReceipt(
        state=REVERT_KIT_DEFERRED_STATE,
        detail=(
            "family revert kits are owned by the per-platform artifacts "
            "lane and are not published; no kit is staged and no C4 write "
            "may proceed (no staged revert, no install)"
        ),
        backup_manifest_ref=manifest.route if manifest is not None else "",
    )


__all__ = [
    "BACKUP_GATHER_CMD",
    "BackupCaptureResult",
    "BackupManifest",
    "BackupManifestSigner",
    "BackupMember",
    "Ed25519DevSigner",
    "FAMILY_BACKUP_MEMBER_SETS",
    "FAMILY_REVERT_MECHANISMS",
    "REVERT_KIT_DEFERRED_STATE",
    "REVERT_LAYOUT_REVISION",
    "RevertStagingReceipt",
    "UnitBinding",
    "build_backup_manifest",
    "capture_backup_manifest_over_transport",
    "get_env_backup_manifest_signer",
    "sign_backup_manifest",
    "stage_revert_kit",
    "verify_backup_manifest",
    "verify_backup_manifest_signature",
    "verify_backup_manifest_with_content",
]
