# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-only BCB100/STM32MP157 external-media evidence preflight.

The held BCB100 open-hardware source proves that the production board has a
4 GB eMMC, an SD socket, and selects SD after inserting a card and resetting
from a working eMMC boot.  The held ``bos-build`` configuration and README
prove distinct ``ii1`` SD/eMMC outputs and the vendor's manual eMMC write
topology. An optional published eMMC package establishes the boot components
for two revisions. The SD-specific BSP and field rollback contract remain open.

This module inventories those local sources from already-held files.  It does
not clone repositories, build firmware, execute helpers, contact a device, or
open a raw device.  Its result is never build or write authority.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Optional

from dcent_toolbox.core.bcb100_braiins_package import analyze_braiins_bcb100_emmc
from dcent_toolbox.core.dcentos_install_matrix import policy_for

__all__ = [
    "BCB100_BOARD_TARGET",
    "Bcb100EvidenceError",
    "Bcb100ExternalMediaAnalysis",
    "analyze_bcb100_held_corpus",
    "write_bcb100_evidence_report",
]


BCB100_BOARD_TARGET = "bcb100-s19jpro"
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_BRAIINS_PACKAGE_BYTES = 64 * 1024 * 1024

_BCB100_README = Path("research/repos/BCB100/README.md")
_BCB100_IPC2581 = Path(
    "research/repos/BCB100/"
    "FAB-BRR_CB_P03_REV_A1_1-STM32MP157-A.3/IPC-2581 Files/"
    "BRR_CB_P03_REV_A1_1-STM32MP157.cvg"
)
_BOS_CONFIG = Path("research/repos/bos-build/defaults/stm32mp15_ii1.conf")
_BOS_BOOTSTRAP = Path("research/repos/bos-build/scripts/00_bootstrap.sh")
_BOS_README = Path("research/repos/bos-build/README.md")

_EXPECTED_BOS_ARTIFACTS = (
    "openwrt-stm32mp15-ii1-emmc-mmcblk0bootx.img.gz",
    "openwrt-stm32mp15-ii1-emmc-mmcblk0.img.gz",
    "openwrt-stm32mp15-ii1-emmc-squashfs-mmcblk0gp0.img",
    "openwrt-stm32mp15-ii1-emmc-squashfs-sysupgrade.tar",
    "openwrt-stm32mp15-ii1-sd-squashfs-user.img.gz",
    "openwrt-stm32mp15-ii1-sd-squashfs-sysupgrade.tar",
)

_EVIDENCED_EMMC_WRITE_TOPOLOGY = (
    "decompress the two gzip-wrapped eMMC boot artifacts on an SD-booted BCB100",
    "clear force_ro on /dev/mmcblk0boot0 and /dev/mmcblk0boot1",
    "configure the eMMC boot bus with mmc bootbus set single_backward x1 x1",
    "erase the first 16 MiB of /dev/mmcblk0 before publishing FIP",
    "write the same FSBL image to both /dev/mmcblk0boot0 and /dev/mmcblk0boot1",
    "enable eMMC boot partition 1 with boot acknowledgement",
    "write FIP at byte offset zero of /dev/mmcblk0",
    "write the squashfs root image at byte offset zero of /dev/mmcblk0gp0",
    "sync all writes before shutdown",
)

_IRREVERSIBLE_MANUFACTURING_STEPS = (
    "OTP MAC address programming through stm32-romem0",
    "OTP BCB100 board serial programming through stm32-romem0",
    "OTP miner hardware identifier programming through stm32-romem0",
    "eMMC enhanced-attribute/general-purpose-partition provisioning",
    "eMMC write-reliability finalization with mmc write_reliability set -y",
)

_MISSING_BOOT_CONTRACT = (
    "openwrt: join the ii1 DEVICE_sd and DEVICE_emmc image recipes to generated release media",
    "bos-packages: join boot-stm32mp15_ii1 package source to the exact installed boot script",
    "arm-trusted-firmware-stm: join the TF-A source revision and board configuration to the release first stage",
    "u-boot-stm: join the U-Boot source revision, board configuration and boot environment to release bytes",
    "linux-stm: join the ii1 kernel source revision, config and device tree to release bytes",
    "exact ii1 SD disk bytes with an independently published digest",
    "a target-witnessed, power-loss-safe transaction and recovery/rollback contract for the documented eMMC write topology",
    "a source-pinned recovery procedure binding BOOT0/BOOT1/BOOT2 states, reset, UART or USB mode, electrical level, baud, and connector orientation",
)


class Bcb100EvidenceError(ValueError):
    """Raised when local evidence identity or file safety cannot be proven."""


@dataclass(frozen=True)
class Bcb100SourceEvidence:
    role: str
    path: str
    sha256: str
    size: int
    state: str


@dataclass(frozen=True)
class Bcb100ExternalMediaAnalysis:
    board_target: str
    control_board: str
    soc: str
    state: str
    proof_scope: str
    proof_ceiling: str
    boot_source_default: str
    sd_boot_selection: str
    emmc_capacity: str
    debug_uart_evidence: str
    recovery_strap_evidence: str
    bos_device_selectors: tuple[str, ...]
    expected_bos_artifacts: tuple[str, ...]
    emmc_write_topology: tuple[str, ...]
    irreversible_manufacturing_steps: tuple[str, ...]
    source_evidence: tuple[Bcb100SourceEvidence, ...]
    proof_facets: dict[str, str]
    missing_evidence: tuple[str, ...]
    blockers: tuple[str, ...]
    matrix_external_media_authorization: str
    matrix_external_media_write_allowed: bool
    braiins_emmc_package: dict | None = None
    artifact_generation_authorized: bool = False
    external_media_write_authorized: bool = False
    persistent_storage_write_authorized: bool = False
    raw_device_reachable: bool = False
    execution_state: str = "not_started"
    device_contact: str = "none"
    network_contact: str = "none"

    def to_dict(self) -> dict:
        report = asdict(self)
        if self.braiins_emmc_package is None:
            del report["braiins_emmc_package"]
        return report


def _read_regular_source(
    root: Path, relative: Path, role: str, *, max_bytes: int = MAX_SOURCE_BYTES
) -> tuple[bytes, Bcb100SourceEvidence]:
    path = root / relative
    try:
        path_identity = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise Bcb100EvidenceError(
            f"missing or unreadable held source {role}: {relative.as_posix()}: {exc}"
        ) from exc
    if stat.S_ISLNK(path_identity.st_mode):
        raise Bcb100EvidenceError(f"{role} must not be a symlink: {relative.as_posix()}")
    if not stat.S_ISREG(path_identity.st_mode):
        raise Bcb100EvidenceError(f"{role} must be a regular file")
    if path_identity.st_nlink != 1:
        raise Bcb100EvidenceError(f"{role} must not be multiply linked")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Bcb100EvidenceError(
            f"missing or unreadable held source {role}: {relative.as_posix()}: {exc}"
        ) from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise Bcb100EvidenceError(f"{role} must be a regular file")
        if before.st_nlink != 1:
            raise Bcb100EvidenceError(f"{role} must not be multiply linked")
        if (path_identity.st_dev, path_identity.st_ino) != (before.st_dev, before.st_ino):
            raise Bcb100EvidenceError(f"{role} path identity changed before inspection")
        if before.st_size > max_bytes:
            raise Bcb100EvidenceError(
                f"{role} exceeds the {max_bytes} byte inspection limit"
            )
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise Bcb100EvidenceError(f"{role} grew beyond its inspection limit")
            digest.update(chunk)
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if total != before.st_size or (
            before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns
        ) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
            after.st_ctime_ns,
        ):
            raise Bcb100EvidenceError(f"{role} changed while it was inspected")
    finally:
        os.close(descriptor)
    return b"".join(chunks), Bcb100SourceEvidence(
        role=role,
        path=relative.as_posix(),
        sha256=digest.hexdigest(),
        size=total,
        state="held-regular-file-hashed",
    )


def _require_tokens(payload: bytes, role: str, tokens: tuple[bytes, ...]) -> None:
    missing = [token.decode("ascii") for token in tokens if token not in payload]
    if missing:
        raise Bcb100EvidenceError(
            f"{role} does not contain the expected held-source declarations: {missing}"
        )


def analyze_bcb100_held_corpus(
    workspace_root: Path,
    *,
    board_target: str = BCB100_BOARD_TARGET,
    braiins_emmc: Path | None = None,
) -> Bcb100ExternalMediaAnalysis:
    """Inventory exact held BCB100 sources and return a no-write plan."""

    if board_target != BCB100_BOARD_TARGET:
        raise Bcb100EvidenceError(
            f"board_target must be exact {BCB100_BOARD_TARGET!r}; got {board_target!r}"
        )
    supplied = Path(workspace_root)
    if supplied.is_symlink():
        raise Bcb100EvidenceError("workspace_root must not be a symlink")
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise Bcb100EvidenceError(f"cannot resolve workspace_root: {exc}") from exc
    if not root.is_dir():
        raise Bcb100EvidenceError("workspace_root must be a directory")

    readme, readme_evidence = _read_regular_source(root, _BCB100_README, "bcb100-readme")
    _require_tokens(
        readme,
        "bcb100-readme",
        (
            b"STM32MP157CAB3",
            b"128 MB RAM and 4GB of eMMC memory",
            b"By default eMMC is chosen",
            b"the default boot",
            b"the MPU will boot OS from the SD card",
        ),
    )
    ipc, ipc_evidence = _read_regular_source(root, _BCB100_IPC2581, "bcb100-ipc2581")
    _require_tokens(
        ipc,
        "bcb100-ipc2581",
        (
            b'net="UART4_RX"',
            b'net="UART4_TX"',
            b'net="BOOT0"',
            b'net="BOOT1"',
            b'net="BOOT2"',
            b'net="CARD_DETECT"',
            b'net="SDMMC1_CK"',
            b'net="SDMMC2_CK"',
        ),
    )
    config, config_evidence = _read_regular_source(root, _BOS_CONFIG, "bos-ii1-config")
    _require_tokens(
        config,
        "bos-ii1-config",
        (
            b"CONFIG_TARGET_stm32mp15_ii1=y",
            b"CONFIG_TARGET_DEVICE_stm32mp15_ii1_DEVICE_emmc=y",
            b"CONFIG_TARGET_DEVICE_stm32mp15_ii1_DEVICE_sd=y",
            b"CONFIG_PACKAGE_boot-stm32mp15_ii1=y",
            b"CONFIG_EXTERNAL_ARM_TRUSTED_FIRMWARE_STM32MP15_TREE",
            b"CONFIG_EXTERNAL_KERNEL_TREE=\"../linux-stm\"",
            b"CONFIG_EXTERNAL_UBOOT_STM32MP15_TREE=\"../u-boot-stm\"",
        ),
    )
    bootstrap, bootstrap_evidence = _read_regular_source(
        root, _BOS_BOOTSTRAP, "bos-bootstrap"
    )
    _require_tokens(
        bootstrap,
        "bos-bootstrap",
        tuple(
            name.encode("ascii")
            for name in (
                "openwrt",
                "bos-assets",
                "bos-packages",
                "linux-stm",
                "u-boot-stm",
                "arm-trusted-firmware-stm",
            )
        ),
    )
    bos_readme, bos_readme_evidence = _read_regular_source(
        root, _BOS_README, "bos-build-readme"
    )
    _require_tokens(
        bos_readme,
        "bos-build-readme",
        tuple(name.encode("ascii") for name in _EXPECTED_BOS_ARTIFACTS)
        + (
            b"echo 0 > /sys/class/block/mmcblk0boot0/force_ro",
            b"echo 0 > /sys/class/block/mmcblk0boot1/force_ro",
            b"mmc bootbus set single_backward x1 x1 /dev/mmcblk0",
            b"dd if=/dev/zero of=/dev/mmcblk0 bs=4M count=4",
            b"dd if=$FSBL of=/dev/mmcblk0boot0 bs=4096 conv=fsync",
            b"dd if=$FSBL of=/dev/mmcblk0boot1 bs=4096 conv=fsync",
            b"mmc bootpart enable 1 1 /dev/mmcblk0",
            b"dd if=$FIP of=/dev/mmcblk0 bs=4096 conv=fsync",
            b"of=/dev/mmcblk0gp0 bs=4M conv=fsync",
            b"mmc write_reliability set -y 0 /dev/mmcblk0",
        ),
    )

    missing_repositories = tuple(
        name
        for name in (
            "openwrt",
            "bos-assets",
            "bos-packages",
            "linux-stm",
            "u-boot-stm",
            "arm-trusted-firmware-stm",
        )
        if not (root / "knowledge-base" / "repos" / name).is_dir()
    )
    row = policy_for(board_target)
    if row is None or row.family != "stm32mp15":
        raise Bcb100EvidenceError("independent enablement matrix lacks exact STM32MP15 target")
    if row.external_media_write_allowed:
        raise Bcb100EvidenceError(
            "matrix unexpectedly grants BCB100 external-media writes while the boot contract is incomplete"
        )

    package = None
    if braiins_emmc is not None:
        artifact = Path(braiins_emmc)
        raw, _ = _read_regular_source(
            artifact.parent, Path(artifact.name), "Braiins BCB100 eMMC package",
            max_bytes=MAX_BRAIINS_PACKAGE_BYTES,
        )
        try:
            package = analyze_braiins_bcb100_emmc(raw)
        except ValueError as exc:
            raise Bcb100EvidenceError(str(exc)) from exc

    missing = _MISSING_BOOT_CONTRACT + tuple(
        f"held bootstrap dependency repository is absent: knowledge-base/repos/{name}"
        for name in missing_repositories
    )
    blockers = (
        "This comparison still needs a build-matched ii1 SD release and a target boot witness.",
        "No held bytes bind a DCENT_OS root filesystem to the exact ii1 boot chain.",
        "The documented manufacturing flow includes OTP and one-time eMMC operations and is not a rollback-safe field installer.",
        "The independent hardware-enablement matrix denies BCB100 external-media writes.",
    )
    return Bcb100ExternalMediaAnalysis(
        board_target=board_target,
        control_board="BRR_CB_P03_REV_A1_1-STM32MP157",
        soc="STM32MP157CAB3",
        state="held-corpus-boot-contract-incomplete",
        proof_scope=(
            "local-bcb100-source-and-published-emmc-package-inventory"
            if package else "local-held-bcb100-source-inventory-only"
        ),
        proof_ceiling=(
            "published-emmc-components-and-declared-board-revisions"
            if package else "hardware-build-and-manual-write-topology-evidence"
        ),
        boot_source_default="emmc-source-documented",
        sd_boot_selection="insert-sd-then-reset-source-documented",
        emmc_capacity="4GB-source-documented",
        debug_uart_evidence="UART4_RX/TX-nets-held-ipc2581; console-parameters-unproven",
        recovery_strap_evidence="BOOT0/BOOT1/BOOT2-nets-held-ipc2581; operational-states-unproven",
        bos_device_selectors=("stm32mp15_ii1/DEVICE_sd", "stm32mp15_ii1/DEVICE_emmc"),
        expected_bos_artifacts=_EXPECTED_BOS_ARTIFACTS,
        emmc_write_topology=_EVIDENCED_EMMC_WRITE_TOPOLOGY,
        irreversible_manufacturing_steps=_IRREVERSIBLE_MANUFACTURING_STEPS,
        source_evidence=(
            readme_evidence,
            ipc_evidence,
            config_evidence,
            bootstrap_evidence,
            bos_readme_evidence,
        ),
        proof_facets={
            "board_identity": "held-open-hardware-source",
            "sd_boot_selection": "held-open-hardware-source",
            "bos_sd_emmc_build_selectors": "held-build-config",
            "bos_output_artifact_names": "held-build-documentation",
            "emmc_manual_write_topology": "held-build-documentation",
            "emmc_irreversible_manufacturing_steps": "held-build-documentation-do-not-execute",
            "debug_uart_nets": "held-ipc2581-source",
            "boot_strap_nets": "held-ipc2581-source",
            "recovery_operational_contract": "missing",
            "boot_chain_bytes": "published-emmc-package-hash-matched" if package else "missing",
            "device_tree": "two-emmc-fip-revisions-parsed" if package else "missing",
            "media_partition_layout": "write-topology-documented-generated-layout-source-missing",
            "emmc_provisioning_semantics": "manual-manufacturing-flow-documented-field-rollback-missing",
            "boot_witness": "not_observed",
        },
        missing_evidence=missing,
        blockers=blockers,
        matrix_external_media_authorization=row.external_media_authorization,
        matrix_external_media_write_allowed=row.external_media_write_allowed,
        braiins_emmc_package=package,
    )


def write_bcb100_evidence_report(
    analysis: Bcb100ExternalMediaAnalysis, output_path: Path
) -> Path:
    """Create one local JSON report without following or replacing anything."""

    supplied = Path(output_path)
    if supplied.exists() or supplied.is_symlink():
        raise Bcb100EvidenceError("output path must not already exist or be a symlink")
    try:
        parent = supplied.parent.resolve(strict=True)
    except OSError as exc:
        raise Bcb100EvidenceError(f"cannot resolve output directory: {exc}") from exc
    if not parent.is_dir():
        raise Bcb100EvidenceError("output parent must be a directory")
    destination = parent / supplied.name
    payload = (json.dumps(analysis.to_dict(), indent=2) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(destination, flags, 0o600)
    except OSError as exc:
        raise Bcb100EvidenceError(f"cannot create exclusive report output: {exc}") from exc
    try:
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise Bcb100EvidenceError("short write while creating evidence report")
            view = view[written:]
        os.fsync(descriptor)
    except Exception:
        os.close(descriptor)
        try:
            destination.unlink()
        except OSError:
            pass
        raise
    os.close(descriptor)
    return destination
