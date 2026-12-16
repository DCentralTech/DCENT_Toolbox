# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Capability-gated AM2 DCENT_OS external-media construction.

The generated hardware matrix is the authority for *removable-media* writes;
the persistent sysupgrade authorization is intentionally ignored here.  This
module only builds and validates a regular ``.img`` file.  It never opens a
block device or contacts a miner; callers may pass the validated image to the
separately guarded :mod:`dcent_toolbox.core.sdcard_writer`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
from typing import Callable, Mapping, Sequence

from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.vnish_sd_builder import repo_root_from_here


@dataclass(frozen=True)
class Am2MediaSpec:
    board_target: str
    builder_relative: str
    fixed_args: tuple[str, ...]
    image_relative: str
    manifest_schema: str
    manifest_target: str
    required_inputs: tuple[str, ...] = ()


AM2_MEDIA_SPECS: Mapping[str, Am2MediaSpec] = {
    "am2-s17p": Am2MediaSpec(
        board_target="am2-s17p",
        builder_relative="projects/dcentos/scripts/build_sd_s19pro.sh",
        fixed_args=("--variant", "s17p"),
        image_relative="projects/dcentos/output/dcentos-s17pro-sd.img",
        manifest_schema="dcentos.sd_boot_media_manifest.v1",
        manifest_target="am2-s17p-sd",
    ),
    "am2-s17plus": Am2MediaSpec(
        board_target="am2-s17plus",
        builder_relative="projects/dcentos/scripts/build_sd_s19pro.sh",
        fixed_args=("--variant", "s17plus"),
        image_relative="projects/dcentos/output/dcentos-s17plus-sd.img",
        manifest_schema="dcentos.sd_boot_media_manifest.v1",
        manifest_target="am2-s17plus-sd",
    ),
    "am2-t17": Am2MediaSpec(
        board_target="am2-t17",
        builder_relative="projects/dcentos/scripts/build_sd_s19pro.sh",
        fixed_args=("--variant", "t17"),
        image_relative="projects/dcentos/output/dcentos-t17-sd.img",
        manifest_schema="dcentos.sd_boot_media_manifest.v1",
        manifest_target="am2-t17-sd",
    ),
    "am2-t17plus": Am2MediaSpec(
        board_target="am2-t17plus",
        builder_relative="projects/dcentos/scripts/build_sd_s19pro.sh",
        fixed_args=("--variant", "t17plus"),
        image_relative="projects/dcentos/output/dcentos-t17plus-sd.img",
        manifest_schema="dcentos.sd_boot_media_manifest.v1",
        manifest_target="am2-t17plus-sd",
    ),
    "am2-s19pro": Am2MediaSpec(
        board_target="am2-s19pro",
        builder_relative="projects/dcentos/scripts/build_sd_s19pro.sh",
        fixed_args=("--variant", "s19pro"),
        image_relative="projects/dcentos/output/dcentos-s19pro-sd.img",
        manifest_schema="dcentos.sd_boot_media_manifest.v1",
        manifest_target="am2-s19pro-sd",
    ),
    "am2-s19j": Am2MediaSpec(
        board_target="am2-s19j",
        builder_relative=(
            "projects/dcentos/scripts/build_am2_s19jpro_sd_disk_image.sh"
        ),
        fixed_args=(),
        image_relative=(
            "projects/dcentos/buildroot/output/images/"
            "sd_card_am2_s19jpro/dcentos-am2-s19jpro.img"
        ),
        manifest_schema="dcentos.am2_s19jpro_sd_image_manifest.v2",
        manifest_target="am2-s19jpro-sd",
        required_inputs=("artifacts",),
    ),
}

_S19J_VALUE_FLAGS = {
    "artifacts": "--artifacts",
    "payload_tar": "--payload-tar",
    "payload_dir": "--payload-dir",
    "bitstream": "--bitstream",
    "xil_config": "--xil-config",
    "size_mb": "--size-mb",
}

MAX_MANIFEST_BYTES = 1024 * 1024
MIN_IMAGE_SIZE_MB = 96
MAX_IMAGE_SIZE_MB = 4096
S19J_ARTIFACT_MANIFEST = "artifacts.manifest.json"


def _repo_root(repo_root: Path | None) -> Path:
    return (repo_root or repo_root_from_here()).resolve()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _unique_json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    value: dict[str, object] = {}
    for key, item in pairs:
        if key in value:
            raise ValueError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def _validate_s19j_artifact_stage(root: Path) -> list[str]:
    """Validate the exact local stage emitted by stage_am2_sd_artifacts.py."""

    blockers: list[str] = []
    manifest = root / S19J_ARTIFACT_MANIFEST
    if manifest.is_symlink() or not manifest.is_file():
        return [
            f"S19j artifact directory lacks regular non-symlink {S19J_ARTIFACT_MANIFEST}"
        ]
    try:
        with manifest.open("rb") as handle:
            raw = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(raw) > MAX_MANIFEST_BYTES:
            return ["S19j artifact-stage manifest exceeds the safety limit"]
        document = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_json_object
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        return [f"cannot parse S19j artifact-stage manifest: {exc}"]
    if not isinstance(document, dict):
        return ["S19j artifact-stage manifest root must be an object"]
    expected = {
        "schema": "dcentos.am2_sd_artifacts_stage.v2",
        "board_target": "am2-s19j",
        "control_board_family": "zynq-bm3-am2",
        "media_target": "am2-s19jpro-sd",
        "provenance_scope": "local-snapshot-integrity-only",
        "ready_for_complete_build": True,
    }
    for field, value in expected.items():
        if document.get(field) != value:
            blockers.append(f"S19j artifact-stage manifest {field} mismatch")
    artifacts = document.get("artifacts")
    if not isinstance(artifacts, dict):
        blockers.append("S19j artifact-stage manifest has no artifact inventory")
        return blockers
    for name in ("BOOT.bin", "uImage", "devicetree.dtb"):
        record = artifacts.get(name)
        if not isinstance(record, dict) or record.get("present") is not True:
            blockers.append(f"S19j artifact-stage manifest does not admit {name}")
            continue
        size = record.get("bytes")
        expected_hash = record.get("sha256")
        path = root / name
        if path.is_symlink() or not path.is_file():
            blockers.append(f"S19j staged artifact is absent or unsafe: {name}")
            continue
        if type(size) is not int or size <= 0 or path.stat().st_size != size:
            blockers.append(f"S19j staged artifact size mismatch: {name}")
            continue
        if not _valid_sha256(expected_hash) or _sha256_file(path) != expected_hash:
            blockers.append(f"S19j staged artifact SHA256 mismatch: {name}")
    return blockers


def _base_result(spec: Am2MediaSpec | None, board_target: str) -> dict[str, object]:
    return {
        "board_target": board_target,
        "state": "not_started",
        "success": False,
        "proof_scope": "local_artifact_only",
        "device_contact": "none",
        "block_device_write": "none",
        "persistent_install_authorized": False,
        "nand_mutation_authorized": False,
        "external_media_mode": "",
        "external_media_maturity": "",
        "external_media_authorization": "denied",
        "builder": spec.builder_relative if spec else "",
        "command": [],
        "image_path": "",
        "manifest_path": "",
        "image_sha256": "",
        "fresh_output_state": "not_checked",
        "message": "",
        "next_step": "",
        "stdout": "",
        "stderr": "",
    }


def _builder_command(
    spec: Am2MediaSpec,
    root: Path,
    inputs: Mapping[str, object],
    *,
    verify_donor_only: bool,
    build_token: str = "",
) -> tuple[list[str], list[str]]:
    blockers: list[str] = []
    command = ["bash", str(root / spec.builder_relative), *spec.fixed_args]
    if spec.manifest_schema == "dcentos.sd_boot_media_manifest.v1":
        if verify_donor_only:
            command.append("--verify-donor-only")
        for name in ("rootfs", "runtime", "output"):
            value = inputs.get(name)
            if value in (None, ""):
                continue
            candidate = Path(str(value)).expanduser()
            if not candidate.is_absolute():
                candidate = root / candidate
            if name != "output" and (not candidate.is_file() or candidate.is_symlink()):
                blockers.append(f"{name} must be an existing regular file: {candidate}")
            command.extend(("--" + name, str(candidate)))
        unexpected = sorted(key for key, value in inputs.items()
                            if value not in (None, "") and key not in {"rootfs", "runtime", "output"})
        if unexpected:
            blockers.append(
                "this builder does not accept per-run inputs: " + ", ".join(unexpected)
            )
        return command, blockers

    for name in spec.required_inputs:
        if not inputs.get(name):
            blockers.append(f"missing required AM2 builder input: {name}")
    if any(inputs.get(key) for key in ("rootfs", "runtime", "output")):
        blockers.append("rootfs/runtime/output are S17-family or S19 Pro builder inputs")
    if inputs.get("payload_tar") and inputs.get("payload_dir"):
        blockers.append("payload_tar and payload_dir are mutually exclusive")
    path_kinds = {
        "artifacts": "directory",
        "payload_tar": "file",
        "payload_dir": "directory",
        "bitstream": "file",
        "xil_config": "file",
    }
    for name, kind in path_kinds.items():
        raw = inputs.get(name)
        if raw in (None, ""):
            continue
        candidate = Path(str(raw)).expanduser()
        if not candidate.is_absolute():
            candidate = root / candidate
        present = candidate.is_dir() if kind == "directory" else candidate.is_file()
        if not present:
            blockers.append(f"{name} is not an existing {kind}: {candidate}")
        elif name == "artifacts":
            blockers.extend(_validate_s19j_artifact_stage(candidate))
    size_mb = inputs.get("size_mb")
    if size_mb not in (None, ""):
        try:
            size_value = int(str(size_mb), 10)
        except ValueError:
            blockers.append("size_mb must be a base-10 integer")
        else:
            if not MIN_IMAGE_SIZE_MB <= size_value <= MAX_IMAGE_SIZE_MB:
                blockers.append(
                    f"size_mb must be between {MIN_IMAGE_SIZE_MB} and "
                    f"{MAX_IMAGE_SIZE_MB}"
                )
    for name, flag in _S19J_VALUE_FLAGS.items():
        value = inputs.get(name)
        if value in (None, ""):
            continue
        command.extend((flag, str(value)))
    if build_token:
        command.extend(("--toolbox-build-token", build_token))
    if verify_donor_only:
        command.append("--validate-inputs-only")
        return command, blockers
    return command, blockers


def _output_stamp(path: Path) -> tuple[int, int, int, int, int] | None:
    """Return enough identity/freshness metadata to detect a builder no-op."""

    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"output is not a regular non-symlink file: {path}")
    metadata = path.stat()
    if getattr(metadata, "st_nlink", 1) != 1:
        raise ValueError(f"output is multiply linked: {path}")
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _valid_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _validate_manifest(
    spec: Am2MediaSpec,
    image: Path,
    *,
    expected_build_token: str = "",
) -> tuple[bool, str, str]:
    manifest = Path(f"{image}.manifest.json")
    if not image.is_file() or image.is_symlink():
        return False, "built image is absent or not a regular non-symlink file", ""
    if not manifest.is_file() or manifest.is_symlink():
        return False, "image manifest is absent or not a regular non-symlink file", ""
    try:
        with manifest.open("rb") as handle:
            raw_manifest = handle.read(MAX_MANIFEST_BYTES + 1)
        if len(raw_manifest) > MAX_MANIFEST_BYTES:
            return False, "image manifest exceeds the safety limit", ""
        document = json.loads(raw_manifest.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return False, f"cannot parse image manifest: {exc}", ""
    if document.get("schema") != spec.manifest_schema:
        return False, "image manifest schema does not match the selected builder", ""
    if document.get("target") != spec.manifest_target:
        return False, "image manifest target does not match the selected board", ""
    if spec.manifest_schema == "dcentos.sd_boot_media_manifest.v1":
        if document.get("board_target") != spec.board_target:
            return False, "image manifest board_target mismatch", ""
        for field in ("persistent_install_authorized", "nand_mutation_authorized"):
            if document.get(field) is not False:
                return False, f"image manifest unexpectedly authorizes {field}", ""
    else:
        if document.get("board_target") != spec.board_target:
            return False, "image manifest board_target mismatch", ""
        if document.get("control_board_family") != "zynq-bm3-am2":
            return False, "image manifest control-board family mismatch", ""
        if document.get("install_scope") != "external_media_boot":
            return False, "image manifest install scope is not external-media boot", ""
        if document.get("requires_sd_present") is not True:
            return False, "image manifest must require the SD card to remain present", ""
        for field in ("persistent_install_authorized", "nand_mutation_authorized"):
            if document.get(field) is not False:
                return False, f"image manifest unexpectedly authorizes {field}", ""
        if not expected_build_token or document.get("build_invocation_token") != expected_build_token:
            return False, "image manifest build token is stale or does not match this invocation", ""
        idle_first = document.get("idle_first")
        if not isinstance(idle_first, dict) or idle_first != {
            "config_validated": True,
            "mining_enabled": False,
            "pool_url_empty": True,
            "pool_worker_empty": True,
        }:
            return False, "image manifest does not prove the idle-first config gate", ""
        provenance = document.get("artifact_provenance")
        if not isinstance(provenance, dict):
            return False, "image manifest lacks exact artifact provenance", ""
        if provenance.get("trust_scope") != "local-input-integrity-only":
            return False, "image manifest artifact provenance overclaims its trust scope", ""
        required = ("BOOT.bin", "uImage", "devicetree.dtb", "system.bit", "rootfs", "xil_config")
        for name in required:
            record = provenance.get(name)
            if not isinstance(record, dict):
                return False, f"image manifest lacks provenance for {name}", ""
            size = record.get("size_bytes")
            if type(size) is not int or size <= 0 or not _valid_sha256(record.get("sha256")):
                return False, f"image manifest has invalid provenance for {name}", ""
        source_manifest = provenance.get("boot_artifact_manifest")
        if not isinstance(source_manifest, dict) or not _valid_sha256(
            source_manifest.get("sha256")
        ):
            return False, "image manifest lacks target-bound boot manifest provenance", ""
        rootfs_manifest = provenance.get("rootfs_source_manifest")
        if not isinstance(rootfs_manifest, dict) or not _valid_sha256(
            rootfs_manifest.get("sha256")
        ):
            return False, "image manifest lacks target-bound rootfs manifest provenance", ""
    if document.get("allow_incomplete") is not False:
        return False, "incomplete AM2 media is not accepted by Toolbox", ""
    if document.get("boot_artifacts_complete") is not True:
        return False, "AM2 image does not contain a complete boot-artifact set", ""
    actual_size = image.stat().st_size
    if document.get("image") != image.name:
        return False, "image basename does not match its manifest", ""
    if document.get("image_size_bytes") != actual_size:
        return False, "image size does not match its manifest", ""
    actual_hash = _sha256_file(image)
    if document.get("image_sha256") != actual_hash:
        return False, "image SHA256 does not match its manifest", actual_hash
    return True, "hash-bound complete AM2 boot image validated", actual_hash


def prepare_am2_external_media(
    board_target: str,
    *,
    execute: bool = False,
    repo_root: Path | None = None,
    builder_inputs: Mapping[str, object] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    """Plan or build one exact AM2 external-media artifact.

    ``execute=False`` is a no-output preflight. For S17 Pro/S19 Pro it also
    executes the builder's hash-only donor verifier. For S19j Pro it validates
    the exact required local inputs because that legacy builder has no
    donor-only mode. Neither branch opens a block device.
    """

    target = (board_target or "").strip().lower()
    spec = AM2_MEDIA_SPECS.get(target)
    result = _base_result(spec, target)
    if spec is None:
        result.update(
            state="unsupported_target",
            message=f"no typed AM2 external-media builder for {target!r}",
            next_step="Choose an exact S17-family, S19 Pro, or S19j Pro target.",
        )
        return result

    policy = policy_for(target)
    if policy is None:
        result.update(state="policy_missing", message="hardware matrix row is missing")
        return result
    result.update(
        external_media_mode=policy.external_media_mode,
        external_media_maturity=policy.external_media_maturity,
        external_media_authorization=policy.external_media_authorization,
    )
    if (
        policy.external_media_mode != "boot_only"
        or not policy.external_media_write_allowed
    ):
        result.update(
            state="policy_refused",
            message=(
                "the independent external-media facet does not authorize this "
                "board; persistent sysupgrade policy is not accepted here"
            ),
        )
        return result

    root = _repo_root(repo_root)
    builder = root / spec.builder_relative
    selected_output = dict(builder_inputs or {}).get("output")
    image = (root / Path(str(selected_output)).expanduser()) if selected_output else root / spec.image_relative
    result["image_path"] = str(image)
    result["manifest_path"] = f"{image}.manifest.json"
    if not builder.is_file() or builder.is_symlink():
        result.update(state="builder_missing", message=f"builder unavailable: {builder}")
        return result

    command, blockers = _builder_command(
        spec,
        root,
        dict(builder_inputs or {}),
        verify_donor_only=not execute,
        build_token="",
    )
    result["command"] = command
    if blockers:
        result.update(
            state="input_required",
            message="; ".join(blockers),
            next_step="Supply exact local builder inputs; no device was contacted.",
        )
        return result

    build_token = ""
    before_image = None
    before_manifest = None
    if execute and spec.board_target == "am2-s19j":
        build_token = secrets.token_hex(32)
        command, blockers = _builder_command(
            spec,
            root,
            dict(builder_inputs or {}),
            verify_donor_only=False,
            build_token=build_token,
        )
        result["command"] = command
        try:
            before_image = _output_stamp(image)
            before_manifest = _output_stamp(Path(f"{image}.manifest.json"))
        except (OSError, ValueError) as exc:
            result.update(
                state="output_path_refused",
                message=str(exc),
                fresh_output_state="refused_before_builder",
            )
            return result

    try:
        completed = runner(
            command,
            cwd=str(root),
            check=False,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        result.update(state="builder_failed", message=f"cannot run AM2 builder: {exc}")
        return result
    result["stdout"] = completed.stdout or ""
    result["stderr"] = completed.stderr or ""
    if completed.returncode != 0:
        result.update(
            state="builder_failed",
            message=f"AM2 builder exited with status {completed.returncode}",
            next_step="Resolve the reported local input/tooling failure; no device was opened.",
        )
        return result

    if not execute:
        if spec.board_target == "am2-s19j":
            result.update(
                state="inputs_verified_build_ready",
                success=True,
                message=(
                    "exact target-bound S19j Pro inputs and idle-first config "
                    "passed the host-only builder admission"
                ),
                next_step="Run with execution enabled to construct the Experimental SD image.",
            )
            return result
        result.update(
            state="donor_verified_build_ready",
            success=True,
            message="canonical held AM2 donor passed exact size and SHA256 verification",
            next_step="Run with execution enabled to construct the Experimental SD image.",
        )
        return result

    if spec.board_target == "am2-s19j":
        try:
            after_image = _output_stamp(image)
            after_manifest = _output_stamp(Path(f"{image}.manifest.json"))
        except (OSError, ValueError) as exc:
            result.update(
                state="stale_output_refused",
                message=str(exc),
                fresh_output_state="invalid_after_builder",
            )
            return result
        missing_outputs: list[str] = []
        if after_image is None:
            missing_outputs.append("image")
        if after_manifest is None:
            missing_outputs.append("manifest")
        if missing_outputs:
            result.update(
                state="builder_no_output",
                message=(
                    "AM2 builder returned success without producing "
                    + " and ".join(missing_outputs)
                ),
                fresh_output_state="missing",
            )
            return result
        stale: list[str] = []
        if before_image is not None and after_image == before_image:
            stale.append("image")
        if before_manifest is not None and after_manifest == before_manifest:
            stale.append("manifest")
        if stale:
            result.update(
                state="stale_output_refused",
                message=(
                    "AM2 builder returned success without replacing prior "
                    + " and ".join(stale)
                ),
                fresh_output_state="stale",
            )
            return result
        result["fresh_output_state"] = "fresh"

    valid, detail, image_hash = _validate_manifest(
        spec, image, expected_build_token=build_token
    )
    if not valid:
        result.update(state="manifest_refused", message=detail, image_sha256=image_hash)
        return result
    result.update(
        state="artifact_built",
        success=True,
        image_sha256=image_hash,
        message=detail,
        next_step=(
            "The artifact is Experimental boot-only media. A removable-media "
            "write requires the matrix lab gate and does not authorize NAND/eMMC."
        ),
    )
    return result


__all__ = ["AM2_MEDIA_SPECS", "Am2MediaSpec", "prepare_am2_external_media"]
