# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Prepare a CV1835 ``/nvdata/anthillos`` runtime candidate locally.

Held VNish 1.2.6 evidence proves that an already-open CV1835 runtime can
persist bytes below ``/nvdata/anthillos`` without rewriting GPT, FIP,
``boot.img``, or another raw eMMC region.  The active root overlay is volatile:
held Hashcore Phoenix evidence re-runs the persisted helper after a power
cycle.  No held artifact proves an automatic on-device boot hook.

The resulting artifact is useful for repair/runtime bring-up: it binds an
exact runtime payload and optional configuration to the observed source
capabilities.  A separately gated adapter may stage this candidate, but this
producer itself stays local-only and makes no boot, daemon-start, or OS-install
claim.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final, Optional


OPERATION_KIND: Final = "cv1835-runtime-preparation"
PROOF_SCOPE: Final = "local_artifact_only"
EVIDENCE_SOURCE: Final = (
    "internal development notes"
    "vnish-sd-corpus/CENSUS_AND_FINDINGS.md#finding-1-executed"
)
RAW_INSTALL_ARCHIVE_SHA256: Final = (
    "f469a49eedc43332eb8890326451224a0b197d5b5034150157c9c29f3f2d4387"
)
RAW_BOOT_HELPER_SHA256: Final = (
    "715f18b4aea1923f5ba76c18a37b76bf8428876c0d498b1e95d9d7fa21617576"
)
RAW_BOOTOS_SHA256: Final = (
    "eeee7e91b9b8835705c1f1a61d726ce75dcd9a890eef66e00a56361dcf48035a"
)
RAW_UPDATEOS_SHA256: Final = (
    "54b79373f645e19f251e25b4db6a912ba9c712b43aab538121627176d53f4934"
)
RAW_OVERLAY_SHA256: Final = (
    "54af0a76d40e60c6fcef02ca8ed83b4a351f906499960ef053913b50b425e54d"
)
MAX_RUNTIME_PAYLOAD_BYTES: Final = 256 * 1024 * 1024
MAX_RUNTIME_CONFIG_BYTES: Final = 1024 * 1024

# Only this DCENT_OS board target and the evidenced AnthillOS source family
# are admitted.  Similar model names must not inherit this preparation lane.
ADMITTED_BOARD_TARGET: Final = "cv1835-s19jpro"
ADMITTED_SOURCE_RUNTIME: Final = "vnish-anthillos-1.2.6"
ADMITTED_RUNTIME_HELPER: Final = "tar-xzf-/nvdata/anthillos/overlay.tar.gz-to-root"


class Cv1835PreparationRefused(ValueError):
    """Raised before output mutation when evidence or input is not exact."""


@dataclass(frozen=True)
class Cv1835OpenRuntimeEvidence:
    """Operator-supplied observations from an already-open CV1835 runtime."""

    board_target: str
    soc: str
    source_runtime: str
    root_shell: bool
    emmc_device: str
    config_partition: str
    nvdata_partition: str
    nvdata_mount: str
    nvdata_filesystem: str
    anthillos_runtime_helper: str


@dataclass(frozen=True)
class Cv1835PreparationResult:
    """Truth-scoped result of a local-only preparation."""

    output_dir: Path
    manifest_path: Path
    operation_kind: str = OPERATION_KIND
    proof_scope: str = PROOF_SCOPE
    device_contact: str = "none"
    execution_state: str = "not_started"
    install_authorized: bool = False
    persistent_install_proven: bool = False


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_regular_input(path: Path, label: str, max_bytes: int) -> Path:
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_file():
        raise Cv1835PreparationRefused(
            f"{label} must be an existing regular non-symlink file"
        )
    size = candidate.stat().st_size
    if size <= 0:
        raise Cv1835PreparationRefused(f"{label} must not be empty")
    if size > max_bytes:
        raise Cv1835PreparationRefused(
            f"{label} exceeds the {max_bytes} byte safety limit"
        )
    return candidate.resolve(strict=True)


def _evidence_blockers(evidence: Cv1835OpenRuntimeEvidence) -> tuple[str, ...]:
    expected = {
        "board_target": ADMITTED_BOARD_TARGET,
        "soc": "cv1835",
        "source_runtime": ADMITTED_SOURCE_RUNTIME,
        "root_shell": True,
        "emmc_device": "/dev/mmcblk0",
        "config_partition": "/dev/mmcblk0p5",
        "nvdata_partition": "/dev/mmcblk0p7",
        "nvdata_mount": "/nvdata",
        "nvdata_filesystem": "ext4",
        "anthillos_runtime_helper": ADMITTED_RUNTIME_HELPER,
    }
    observed = asdict(evidence)
    return tuple(
        f"capability mismatch: {name} expected {value!r}, observed {observed[name]!r}"
        for name, value in expected.items()
        if observed[name] != value
    )


def plan_cv1835_nvdata_runtime_preparation(
    evidence: Cv1835OpenRuntimeEvidence,
) -> dict:
    """Return a no-contact plan for the exact evidenced overlay mechanism.

    This is intentionally not an install plan.  Exact capabilities admit a
    separately reviewed runtime-candidate staging adapter; they do not admit
    an eMMC image writer, an automatic boot hook, or a daemon start.
    """

    capability_blockers = list(_evidence_blockers(evidence))
    policy_blockers = [
        "hardware_enablement_matrix denies cv1835-s19jpro OS installation",
        "held Phoenix evidence proves external reinjection is required after reboot; "
        "no automatic on-device boot hook is claimed",
        "runtime staging and rollback require the separately gated cv1835-runtime adapter",
    ]
    return {
        "schema": 1,
        "operation_kind": OPERATION_KIND,
        "board_target": evidence.board_target,
        "evidence_source": EVIDENCE_SOURCE,
        "observed_capabilities": asdict(evidence),
        "capability_state": (
            "exact_open_runtime_observed"
            if not capability_blockers
            else "capability_mismatch"
        ),
        "capability_blockers": capability_blockers,
        "policy_blockers": policy_blockers,
        "proof_scope": PROOF_SCOPE,
        "device_contact": "none",
        "execution_state": "not_started",
        "install_authorized": False,
        "persistent_install_proven": False,
        "runtime_candidate_staging_supported": not capability_blockers,
        "automatic_reinjection_supported": False,
        "daemon_start_supported": False,
        "raw_evidence": {
            "install_archive_sha256": RAW_INSTALL_ARCHIVE_SHA256,
            "boot_helper_sha256": RAW_BOOT_HELPER_SHA256,
            "bootos_sha256": RAW_BOOTOS_SHA256,
            "updateos_sha256": RAW_UPDATEOS_SHA256,
            "vendor_overlay_sha256": RAW_OVERLAY_SHA256,
            "persistence_semantics": (
                "nvdata_bytes_persist; active root overlay is volatile; "
                "external reinjection is required after power cycle"
            ),
        },
        "forbidden_mutations": [
            "raw /dev/mmcblk* writes",
            "GPT mutation",
            "FIP mutation",
            "boot.img mutation",
            "kernel/module/GPIO mutation",
        ],
        "operator_gated_staging_sequence": [
            "read-only re-probe exact CV1835, source-runtime, root-shell, mount, filesystem, and runtime-helper capabilities",
            "upload candidate files to a fresh /tmp directory and verify every SHA256",
            "atomically rename any managed prior DCENT candidate to a rollback directory",
            "publish below /nvdata/anthillos/dcentos-runtime-candidate using regular files only",
            "read back every published file and compare SHA256 before reporting persistent bytes",
            "do not start dcentrald, install a boot hook, modify GPT/FIP/boot.img/raw eMMC/modules/GPIO, or reboot",
        ],
    }


def prepare_cv1835_nvdata_runtime_bundle(
    *,
    payload_path: Path,
    output_dir: Path,
    evidence: Cv1835OpenRuntimeEvidence,
    config_path: Optional[Path] = None,
) -> Cv1835PreparationResult:
    """Create a local candidate bundle; never contacts or writes a miner."""

    plan = plan_cv1835_nvdata_runtime_preparation(evidence)
    if plan["capability_blockers"]:
        raise Cv1835PreparationRefused("; ".join(plan["capability_blockers"]))

    payload = _validate_regular_input(
        payload_path, "runtime payload", MAX_RUNTIME_PAYLOAD_BYTES
    )
    config = (
        _validate_regular_input(
            config_path, "runtime config", MAX_RUNTIME_CONFIG_BYTES
        )
        if config_path is not None
        else None
    )
    destination = Path(output_dir)
    if destination.is_symlink():
        raise Cv1835PreparationRefused("output directory must not be a symlink")
    if destination.exists() and (not destination.is_dir() or any(destination.iterdir())):
        raise Cv1835PreparationRefused(
            "output directory must be absent or an empty regular directory"
        )

    resolved_destination = destination.resolve(strict=False)
    for source, label in ((payload, "runtime payload"), (config, "runtime config")):
        if source is not None and source.parent == resolved_destination:
            raise Cv1835PreparationRefused(
                f"{label} must not already reside inside the output directory"
            )

    destination.mkdir(parents=True, exist_ok=True)
    staged_payload = destination / "dcentrald"
    shutil.copyfile(payload, staged_payload)
    if staged_payload.stat().st_size > MAX_RUNTIME_PAYLOAD_BYTES:
        raise Cv1835PreparationRefused("copied runtime payload exceeds the safety limit")
    staged_payload.chmod(0o755)

    files = [
        {
            "name": staged_payload.name,
            "target_relative_path": "dcentos-runtime-candidate/dcentrald",
            "size": staged_payload.stat().st_size,
            "sha256": _sha256(staged_payload),
            "mode": "0755",
        }
    ]
    if config is not None:
        staged_config = destination / "dcentos-runtime.json"
        shutil.copyfile(config, staged_config)
        if staged_config.stat().st_size > MAX_RUNTIME_CONFIG_BYTES:
            raise Cv1835PreparationRefused("copied runtime config exceeds the safety limit")
        staged_config.chmod(0o600)
        files.append(
            {
                "name": staged_config.name,
                "target_relative_path": (
                    "dcentos-runtime-candidate/dcentos-runtime.json"
                ),
                "size": staged_config.stat().st_size,
                "sha256": _sha256(staged_config),
                "mode": "0600",
            }
        )

    manifest = {
        **plan,
        "bundle_state": "prepared_for_explicit_open_runtime_staging",
        "candidate_target_root": "/nvdata/anthillos",
        "candidate_target_path": "/nvdata/anthillos/dcentos-runtime-candidate",
        "files": files,
    }
    manifest_path = destination / "CV1835_NVDATA_PREPARATION.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return Cv1835PreparationResult(destination, manifest_path)


__all__ = [
    "ADMITTED_BOARD_TARGET",
    "ADMITTED_RUNTIME_HELPER",
    "ADMITTED_SOURCE_RUNTIME",
    "MAX_RUNTIME_CONFIG_BYTES",
    "MAX_RUNTIME_PAYLOAD_BYTES",
    "RAW_BOOT_HELPER_SHA256",
    "RAW_BOOTOS_SHA256",
    "RAW_INSTALL_ARCHIVE_SHA256",
    "RAW_OVERLAY_SHA256",
    "RAW_UPDATEOS_SHA256",
    "Cv1835OpenRuntimeEvidence",
    "Cv1835PreparationRefused",
    "Cv1835PreparationResult",
    "plan_cv1835_nvdata_runtime_preparation",
    "prepare_cv1835_nvdata_runtime_bundle",
]
