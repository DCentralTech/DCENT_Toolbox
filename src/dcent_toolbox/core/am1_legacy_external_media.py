# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, host-only AM1 legacy sibling external-media construction.

The held S9i, S9j, S9D, and T9+ model-specific SD packages all carry the
same outer recovery ``BOOT.bin`` and ``devicetree.dtb`` bytes.  The embedded
U-Boot environment names the legacy ``uImage``/DTB/ramdisk files and loads
them at 0x02000000/0x03000000/0x04000000.  This is independent evidence for
one reusable *recovery boot capability*, not evidence that their hashboard,
voltage-controller, GPIO, or persistent NAND policies are interchangeable.

This module composes that pinned boot chain with the exact held DCENT_OS S9
private-beta legacy payload and produces a regular-file FAT image. For S9i and
S9j, that verified image is eligible for Toolbox's separate guarded raw-media
writer as an explicitly Experimental boot route. This module itself never
opens a block device or authorizes persistent NAND mutation. Cold boot and
management-only runtime safety remain unwitnessed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Final

from dcent_toolbox.unlocks.sd_card_builder import (
    BACKEND_HANDROLLED,
    SDCardImage,
    build_sd_image,
)


RECOVERY_BOOT_SHA256: Final = "4004015bba6ff3d64c7626d3be2e24bf4486fe4bad1261be7b880ca6ef693e1c"
RECOVERY_DTB_SHA256: Final = "0b1493755a432c01c87ed22dc92f7238e3caaead423d7a95166cd06223f46c97"

DCENT_S9_LEGACY_ARTIFACT_SHA256: dict[str, str] = {
    "uEnv.txt": "43a235f0a167044c2f4f6893a2e67274cc8df386e8c14c134aba5a9d5300d0d9",
    "system.bit": "980532de5eb666508dafb111466f30169a70b8b6ea662bdda61e17dbd55a4421",
    "uImage": "903fe7b7b528abc528127097f74ea02a5beff5053b05ca4d5b76c4a62c1df6fc",
    "devicetree.dtb": "c35e3c3b3f5bad862e74de5b6403fe2a31083661ed4ae38ab7b437b577e2ea86",
    "uramdisk.image.gz": "6f81a73179c01172feff66ded08c9a0b2f582abee377d252fc4b3595742e43d1",
}

_MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
_BOOT_NAMES = ("BOOT.bin", "BOOT.BIN")
_PAYLOAD_MAGIC: dict[str, bytes] = {
    "uImage": bytes.fromhex("27051956"),
    "devicetree.dtb": bytes.fromhex("d00dfeed"),
    "uramdisk.image.gz": bytes.fromhex("27051956"),
}


@dataclass(frozen=True)
class Am1LegacyTargetProfile:
    board_target: str
    display_model: str
    evidence_source: str
    evidence_archive_sha256: str
    evidence_confidence: str
    runtime_ceiling: str


AM1_LEGACY_TARGETS: dict[str, Am1LegacyTargetProfile] = {
    "am1-s9i": Am1LegacyTargetProfile(
        "am1-s9i",
        "Antminer S9i",
        "research/firmware-archive/vnish-farm-2026-05-01/stock/"
        "x9-L3/s9i/S9i-sd-recovery-image.rar",
        "84daacecba846fffc8292dd4950b865cd965b5dc5cfd0aa253475f64012e4710",
        "high",
        "capture-first management; S9i cold boot and voltage-controller identity unwitnessed",
    ),
    "am1-s9j": Am1LegacyTargetProfile(
        "am1-s9j",
        "Antminer S9j",
        "research/firmware-archive/vnish-farm-2026-05-01/stock/"
        "x9-L3/s9j/S9j-sd-card-recovery-image.rar",
        "4e595bbc2fe1faf9d3702ad86616924eaebeaa220d604d0e848357349fb40aea",
        "high",
        "capture-first management; S9j cold boot and voltage-controller identity unwitnessed",
    ),
    "am1-s9d": Am1LegacyTargetProfile(
        "am1-s9d",
        "Antminer S9 Dual",
        "research/firmware-archive/SD-Antminer-S9Dual-awesome-3.8.6.zip",
        "1568d06ffd3357f715af9ce40caefefa15a9bbf0e3df629e14362cc16dd849c5",
        "medium",
        "artifact-generation only; S9D runtime topology and safe-idle policy are not proven",
    ),
    "am1-t9plus": Am1LegacyTargetProfile(
        "am1-t9plus",
        "Antminer T9+",
        "research/firmware-archive/SD-Antminer-T9plus-awesome-3.9.zip",
        "519b8fb1dc439965d22bce6a184d4465b3fb03ca4550dd9270ab3231a8fca545",
        "high",
        "capture-first management; nine-chain runtime, GPIO, and safe-idle policy unwitnessed",
    ),
}


@dataclass(frozen=True)
class Am1LegacyArtifactSnapshot:
    role: str
    path: str
    size_bytes: int
    sha256: str
    expected_sha256: str
    integrity_state: str


@dataclass(frozen=True)
class Am1LegacyExternalMediaAnalysis:
    board_target: str
    display_model: str
    state: str
    evidence_confidence: str
    evidence_source: str
    evidence_archive_sha256: str
    boot_chain_sha256: str
    recovery_dtb_sha256: str
    sd_load_contract: str
    physical_selector_state: str
    runtime_ceiling: str
    artifacts: tuple[Am1LegacyArtifactSnapshot, ...]
    missing_or_invalid: tuple[str, ...]
    artifact_build_authorized: bool
    external_media_write_authorized: bool = False
    operator_boot_authorized: bool = False
    persistent_install_authorized: bool = False
    cold_boot_witnessed: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    proof_scope: str = "exact-held-bytes-host-artifact-only"

    def to_dict(self) -> dict:
        return asdict(self)


class Am1LegacyExternalMediaError(ValueError):
    """Raised when a target, source bundle, or output shape is unsafe."""


def _profile(board_target: str) -> Am1LegacyTargetProfile:
    target = (board_target or "").strip().lower()
    profile = AM1_LEGACY_TARGETS.get(target)
    if profile is None:
        expected = ", ".join(sorted(AM1_LEGACY_TARGETS))
        raise Am1LegacyExternalMediaError(
            f"unsupported AM1 legacy target {target!r}; expected one of: {expected}"
        )
    return profile


def _resolve_bundle(bundle_dir: Path) -> Path:
    supplied = Path(bundle_dir)
    try:
        before = supplied.lstat()
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise Am1LegacyExternalMediaError(f"cannot resolve bundle directory: {exc}") from exc
    if supplied.is_symlink() or not stat.S_ISDIR(before.st_mode) or not root.is_dir():
        raise Am1LegacyExternalMediaError(
            "bundle must be a real directory, not a symlink or special file"
        )
    return root


def _artifact_path(root: Path, name: str) -> Path:
    path = root / name
    try:
        if path.resolve(strict=False).parent != root:
            raise Am1LegacyExternalMediaError(f"artifact escapes bundle: {name}")
    except OSError as exc:
        raise Am1LegacyExternalMediaError(f"cannot resolve artifact {name}: {exc}") from exc
    return path


def _snapshot_regular(
    role: str, path: Path, expected_sha256: str
) -> tuple[Am1LegacyArtifactSnapshot, bytes]:
    try:
        before = path.lstat()
    except OSError as exc:
        raise Am1LegacyExternalMediaError(f"missing {role}: {path.name}") from exc
    if path.is_symlink() or not stat.S_ISREG(before.st_mode):
        raise Am1LegacyExternalMediaError(f"{role} must be a regular non-symlink file")
    if before.st_nlink != 1:
        raise Am1LegacyExternalMediaError(f"{role} must not have hard-link aliases")
    if not 0 < before.st_size <= _MAX_ARTIFACT_BYTES:
        raise Am1LegacyExternalMediaError(f"{role} size is outside the bounded policy")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            opened = os.fstat(handle.fileno())
            if not os.path.samestat(before, opened):
                raise Am1LegacyExternalMediaError(f"{role} identity changed while opening")
            payload = handle.read(_MAX_ARTIFACT_BYTES + 1)
            after = os.fstat(handle.fileno())
            if not os.path.samestat(opened, after) or after.st_size != len(payload):
                raise Am1LegacyExternalMediaError(f"{role} identity changed while reading")
    except OSError as exc:
        raise Am1LegacyExternalMediaError(f"cannot safely read {role}: {exc}") from exc
    if len(payload) > _MAX_ARTIFACT_BYTES:
        raise Am1LegacyExternalMediaError(f"{role} exceeds the bounded policy")
    digest = hashlib.sha256(payload).hexdigest()
    return (
        Am1LegacyArtifactSnapshot(
            role=role,
            path=str(path),
            size_bytes=len(payload),
            sha256=digest,
            expected_sha256=expected_sha256,
            integrity_state=(
                "recorded"
                if not expected_sha256
                else "verified"
                if digest == expected_sha256
                else "sha256-mismatch"
            ),
        ),
        payload,
    )


def _locate_boot(root: Path) -> Path:
    # Enumerate directory entries so BOOT.bin/BOOT.BIN do not alias the same
    # entry twice on case-insensitive Windows filesystems.
    try:
        candidates = [path for path in root.iterdir() if path.name in _BOOT_NAMES]
    except OSError as exc:
        raise Am1LegacyExternalMediaError(f"cannot inspect bundle directory: {exc}") from exc
    if len(candidates) != 1:
        raise Am1LegacyExternalMediaError("bundle must contain exactly one of BOOT.bin or BOOT.BIN")
    return candidates[0]


def _validate_magic(name: str, payload: bytes) -> str | None:
    if name in _BOOT_NAMES:
        if len(payload) < 0x28 or payload[0x20:0x28] != bytes.fromhex("665599aa584e4c58"):
            return "BOOT.bin lacks the Xilinx Zynq image header"
        return None
    magic = _PAYLOAD_MAGIC.get(name)
    if magic is not None and not payload.startswith(magic):
        return f"{name} has the wrong container magic"
    if name == "uEnv.txt":
        try:
            text = payload.decode("ascii")
        except UnicodeDecodeError:
            return "uEnv.txt is not ASCII"
        required = (
            "root=/dev/ram0",
            "fpgacmd=",
            "uenvcmd=",
            "fatload mmc 0 0x2000000 uImage",
            "fatload mmc 0 0x3000000 devicetree.dtb",
            "fatload mmc 0 0x4000000 uramdisk.image.gz",
            "bootm 0x2000000 0x4000000 0x3000000",
        )
        missing = [token for token in required if token not in text]
        if missing:
            return f"uEnv.txt lacks the pinned legacy load contract: {missing!r}"
    return None


def analyze_am1_legacy_bundle(
    board_target: str,
    bundle_dir: Path,
) -> Am1LegacyExternalMediaAnalysis:
    """Hash one prospective sibling bundle without building or contacting devices."""
    profile = _profile(board_target)
    root = _resolve_bundle(bundle_dir)
    snapshots: list[Am1LegacyArtifactSnapshot] = []
    problems: list[str] = []

    sources: list[tuple[str, Path, str]] = [
        ("boot_container", _locate_boot(root), RECOVERY_BOOT_SHA256),
        *(
            (name, _artifact_path(root, name), expected)
            for name, expected in DCENT_S9_LEGACY_ARTIFACT_SHA256.items()
        ),
    ]
    for role, path, expected in sources:
        try:
            snapshot, payload = _snapshot_regular(role, path, expected)
        except Am1LegacyExternalMediaError as exc:
            problems.append(str(exc))
            continue
        snapshots.append(snapshot)
        if snapshot.integrity_state != "verified":
            problems.append(f"{path.name} SHA256 {snapshot.sha256} does not match {expected}")
        magic_problem = _validate_magic(path.name, payload)
        if magic_problem:
            problems.append(magic_problem)

    complete = not problems and len(snapshots) == 1 + len(DCENT_S9_LEGACY_ARTIFACT_SHA256)
    experimental_media = complete and profile.board_target in {"am1-s9i", "am1-s9j"}
    return Am1LegacyExternalMediaAnalysis(
        board_target=profile.board_target,
        display_model=profile.display_model,
        state="experimental-bundle-admitted" if complete else "bundle-refused",
        evidence_confidence=profile.evidence_confidence,
        evidence_source=profile.evidence_source,
        evidence_archive_sha256=profile.evidence_archive_sha256,
        boot_chain_sha256=RECOVERY_BOOT_SHA256,
        recovery_dtb_sha256=RECOVERY_DTB_SHA256,
        sd_load_contract=(
            "FAT root BOOT.bin/uEnv.txt/uImage/devicetree.dtb/uramdisk.image.gz; "
            "kernel/DTB/ramdisk at 0x02000000/0x03000000/0x04000000"
        ),
        physical_selector_state=(
            "model-specific SD recovery bundle held; exact PCB jumper/pin position not independently pinned"
        ),
        runtime_ceiling=profile.runtime_ceiling,
        artifacts=tuple(snapshots),
        missing_or_invalid=tuple(problems),
        artifact_build_authorized=complete,
        external_media_write_authorized=experimental_media,
        operator_boot_authorized=experimental_media,
    )


def _refuse_new_output(output_path: Path, sources: tuple[Path, ...]) -> tuple[Path, Path]:
    output = Path(output_path).resolve(strict=False)
    manifest = output.with_suffix(output.suffix + ".manifest.json")
    for label, path in (("image", output), ("manifest", manifest)):
        if path.exists() or path.is_symlink():
            raise Am1LegacyExternalMediaError(
                f"refusing to overwrite existing {label} output: {path}"
            )
    for source in sources:
        try:
            if output == source.resolve(strict=True) or manifest == source.resolve(strict=True):
                raise Am1LegacyExternalMediaError(f"output aliases source artifact: {source}")
        except OSError as exc:
            raise Am1LegacyExternalMediaError(f"cannot compare output and source: {exc}") from exc
    return output, manifest


def _is_reparse(metadata: os.stat_result) -> bool:
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(metadata, "st_file_attributes", 0) & flag)


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset : offset + 1024 * 1024])
        if written <= 0:
            raise Am1LegacyExternalMediaError("short write while publishing AM1 artifact")
        offset += written


def _publish_exclusive_pair(
    image_path: Path,
    manifest_path: Path,
    image_payload: bytes,
    manifest_payload: bytes,
) -> None:
    """Reserve both outputs before writing and never replace operator data."""

    image_path.parent.mkdir(parents=True, exist_ok=True)
    parent = image_path.parent.resolve(strict=True)
    parent_metadata = os.lstat(parent)
    if not stat.S_ISDIR(parent_metadata.st_mode) or _is_reparse(parent_metadata):
        raise Am1LegacyExternalMediaError(
            "output parent must be a real non-reparse directory"
        )
    image = parent / image_path.name
    manifest = parent / manifest_path.name
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    opened: list[tuple[Path, int, os.stat_result]] = []
    try:
        for path in (image, manifest):
            descriptor = os.open(path, flags, 0o600)
            metadata = os.fstat(descriptor)
            current = os.lstat(path)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or getattr(metadata, "st_nlink", 1) != 1
                or _is_reparse(current)
                or not os.path.samestat(metadata, current)
            ):
                os.close(descriptor)
                try:
                    if os.path.samestat(metadata, os.lstat(path)):
                        os.unlink(path)
                except OSError:
                    pass
                raise Am1LegacyExternalMediaError(
                    f"exclusive output identity could not be retained: {path}"
                )
            opened.append((path, descriptor, metadata))

        _write_all(opened[0][1], image_payload)
        os.fsync(opened[0][1])
        _write_all(opened[1][1], manifest_payload)
        os.fsync(opened[1][1])
        for path, descriptor, metadata in opened:
            if not os.path.samestat(metadata, os.fstat(descriptor)) or not os.path.samestat(
                metadata, os.lstat(path)
            ):
                raise Am1LegacyExternalMediaError(
                    f"output identity changed during publication: {path}"
                )
    except (OSError, Am1LegacyExternalMediaError) as exc:
        for path, descriptor, metadata in reversed(opened):
            try:
                current = os.lstat(path)
                if os.path.samestat(metadata, current):
                    os.unlink(path)
            except OSError:
                pass
            try:
                os.close(descriptor)
            except OSError:
                pass
        if isinstance(exc, Am1LegacyExternalMediaError):
            raise
        raise Am1LegacyExternalMediaError(
            f"cannot publish AM1 artifact exclusively: {exc}"
        ) from exc
    else:
        for _, descriptor, _ in opened:
            os.close(descriptor)


def build_am1_legacy_external_media(
    board_target: str,
    bundle_dir: Path,
    output_path: Path,
    *,
    image_size_mb: int = 64,
) -> dict[str, object]:
    """Build one Experimental image; the caller may pass it to the guarded writer."""
    analysis = analyze_am1_legacy_bundle(board_target, bundle_dir)
    if not analysis.artifact_build_authorized:
        raise Am1LegacyExternalMediaError(
            "AM1 legacy bundle refused: " + "; ".join(analysis.missing_or_invalid)
        )

    root = Path(bundle_dir).resolve(strict=True)
    boot = _locate_boot(root)
    sources = (boot,) + tuple(root / name for name in DCENT_S9_LEGACY_ARTIFACT_SHA256)
    output, manifest_path = _refuse_new_output(Path(output_path), sources)

    # Re-open every source once and use the exact bytes from the same fstat +
    # SHA256 pass for staging. This closes the analysis-to-build substitution
    # window without granting any raw-media authority.
    staged_payloads: dict[str, bytes] = {}
    staged_sources = [
        ("boot_container", boot, RECOVERY_BOOT_SHA256, "BOOT.bin"),
        *(
            (name, root / name, expected, name)
            for name, expected in DCENT_S9_LEGACY_ARTIFACT_SHA256.items()
        ),
    ]
    for role, source, expected, output_name in staged_sources:
        snapshot, payload = _snapshot_regular(role, source, expected)
        if snapshot.integrity_state != "verified":
            raise Am1LegacyExternalMediaError(
                f"{source.name} changed after analysis; exact SHA256 no longer matches"
            )
        magic_problem = _validate_magic(source.name, payload)
        if magic_problem:
            raise Am1LegacyExternalMediaError(magic_problem)
        staged_payloads[output_name] = payload

    with tempfile.TemporaryDirectory(prefix="dcent-am1-legacy-") as temporary:
        stage = Path(temporary)
        for name, payload in staged_payloads.items():
            (stage / name).write_bytes(payload)
        # The existing builder independently validates the staged files and
        # reads the produced FAT image back. The hand-rolled backend avoids
        # subprocess or external-tool contact.
        image: SDCardImage = build_sd_image(
            stage,
            stage / "dcent-am1-legacy.img",
            target_model=analysis.board_target,
            image_size_mb=image_size_mb,
            backend=BACKEND_HANDROLLED,
            verify=True,
        )
        if image.verified is not True:
            raise Am1LegacyExternalMediaError(
                "AM1 legacy image did not pass FAT readback"
            )
        image_snapshot, image_payload = _snapshot_regular(
            "built_image", stage / "dcent-am1-legacy.img", ""
        )
        document: dict[str, object] = {
            "schema": "dcentos.am1_legacy_external_media.v1",
            "board_target": analysis.board_target,
            "display_model": analysis.display_model,
            "state": "experimental-host-artifact-built",
            "image": output.name,
            "image_size_bytes": image_snapshot.size_bytes,
            "image_sha256": image_snapshot.sha256,
            "boot_files": list(staged_payloads),
            "builder_backend": image.backend,
            "fat_readback_verified": image.verified,
            "fat_verify_method": image.verify_method,
            "source_analysis": analysis.to_dict(),
            "cold_boot_witnessed": False,
            "operator_boot_authorized": analysis.operator_boot_authorized,
            "external_media_write_authorized": analysis.external_media_write_authorized,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
            "proof_scope": "exact-held-bytes-host-artifact-only",
        }
        manifest_payload = (
            json.dumps(document, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        _publish_exclusive_pair(
            output,
            manifest_path,
            image_payload,
            manifest_payload,
        )
    return {
        **document,
        "image_path": str(output),
        "manifest_path": str(manifest_path),
        "artifact_build_authorized": True,
    }


__all__ = [
    "AM1_LEGACY_TARGETS",
    "DCENT_S9_LEGACY_ARTIFACT_SHA256",
    "RECOVERY_BOOT_SHA256",
    "RECOVERY_DTB_SHA256",
    "Am1LegacyExternalMediaAnalysis",
    "Am1LegacyExternalMediaError",
    "Am1LegacyTargetProfile",
    "analyze_am1_legacy_bundle",
    "build_am1_legacy_external_media",
]
