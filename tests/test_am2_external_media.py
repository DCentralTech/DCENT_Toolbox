# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

import pytest

from dcent_toolbox.core.am2_external_media import (
    AM2_MEDIA_SPECS,
    prepare_am2_external_media,
)


def _stage_builder(root: Path, target: str) -> Path:
    spec = AM2_MEDIA_SPECS[target]
    builder = root / spec.builder_relative
    builder.parent.mkdir(parents=True, exist_ok=True)
    builder.write_text("#!/bin/sh\n", encoding="utf-8")
    return builder


def _stage_s19j_artifacts(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    payloads = {
        "BOOT.bin": b"boot-stage",
        "uImage": b"kernel-stage",
        "devicetree.dtb": b"dtb-stage",
    }
    inventory: dict[str, object] = {}
    for name, payload in payloads.items():
        (root / name).write_bytes(payload)
        inventory[name] = {
            "bytes": len(payload),
            "present": True,
            "sha256": hashlib.sha256(payload).hexdigest(),
            "source_name": name,
        }
    (root / "artifacts.manifest.json").write_text(
        json.dumps(
            {
                "artifacts": inventory,
                "board_target": "am2-s19j",
                "control_board_family": "zynq-bm3-am2",
                "media_target": "am2-s19jpro-sd",
                "provenance_scope": "local-snapshot-integrity-only",
                "ready_for_complete_build": True,
                "schema": "dcentos.am2_sd_artifacts_stage.v2",
            }
        ),
        encoding="utf-8",
    )
    return root


def _build_token(command: list[str]) -> str:
    marker = command.index("--toolbox-build-token")
    return command[marker + 1]


def _write_valid_image_and_manifest(
    root: Path,
    target: str,
    *,
    build_token: str = "",
) -> None:
    spec = AM2_MEDIA_SPECS[target]
    image = root / spec.image_relative
    image.parent.mkdir(parents=True, exist_ok=True)
    image.write_bytes(b"typed AM2 external-media fixture")
    document: dict[str, object] = {
        "schema": spec.manifest_schema,
        "target": spec.manifest_target,
        "image": image.name,
        "image_size_bytes": image.stat().st_size,
        "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
        "allow_incomplete": False,
        "boot_artifacts_complete": True,
    }
    if spec.manifest_schema == "dcentos.sd_boot_media_manifest.v1":
        document.update(
            board_target=target,
            persistent_install_authorized=False,
            nand_mutation_authorized=False,
        )
    else:
        exact_record = {"size_bytes": 64, "sha256": "ab" * 32}
        document.update(
            board_target=target,
            control_board_family="zynq-bm3-am2",
            install_scope="external_media_boot",
            requires_sd_present=True,
            persistent_install_authorized=False,
            nand_mutation_authorized=False,
            build_invocation_token=build_token,
            idle_first={
                "config_validated": True,
                "mining_enabled": False,
                "pool_url_empty": True,
                "pool_worker_empty": True,
            },
            artifact_provenance={
                "trust_scope": "local-input-integrity-only",
                "boot_artifact_manifest": {"sha256": "cd" * 32},
                "rootfs_source_manifest": {"sha256": "ef" * 32},
                "BOOT.bin": exact_record,
                "uImage": exact_record,
                "devicetree.dtb": exact_record,
                "system.bit": exact_record,
                "rootfs": exact_record,
                "xil_config": exact_record,
            },
        )
    Path(f"{image}.manifest.json").write_text(
        json.dumps(document), encoding="utf-8"
    )


def test_unknown_target_refuses_before_runner(tmp_path: Path) -> None:
    called = False

    def runner(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("runner must not be called")

    result = prepare_am2_external_media(
        "am2-future", repo_root=tmp_path, runner=runner
    )
    assert result["state"] == "unsupported_target"
    assert result["device_contact"] == "none"
    assert result["block_device_write"] == "none"
    assert not called


@pytest.mark.parametrize(
    ("target", "variant"),
    [("am2-s17p", "s17p"), ("am2-s17plus", "s17plus"), ("am2-t17", "t17"),
     ("am2-t17plus", "t17plus"), ("am2-s19pro", "s19pro")],
)
def test_dry_run_uses_exact_donor_verifier(
    tmp_path: Path, target: str, variant: str
) -> None:
    _stage_builder(tmp_path, target)
    commands: list[list[str]] = []

    def runner(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="verified", stderr="")

    result = prepare_am2_external_media(target, repo_root=tmp_path, runner=runner)
    assert result["success"] is True
    assert result["state"] == "donor_verified_build_ready"
    assert result["external_media_mode"] == "boot_only"
    assert result["external_media_authorization"] == "lab_only"
    assert result["persistent_install_authorized"] is False
    assert result["nand_mutation_authorized"] is False
    assert commands == [
        [
            "bash",
            str(tmp_path / AM2_MEDIA_SPECS[target].builder_relative),
            "--variant",
            variant,
            "--verify-donor-only",
        ]
    ]


def test_s19j_requires_exact_boot_artifact_directory(tmp_path: Path) -> None:
    _stage_builder(tmp_path, "am2-s19j")
    result = prepare_am2_external_media("am2-s19j", repo_root=tmp_path)
    assert result["state"] == "input_required"
    assert "artifacts" in str(result["message"])

    result = prepare_am2_external_media(
        "am2-s19j",
        repo_root=tmp_path,
        builder_inputs={"artifacts": tmp_path / "boot"},
        runner=lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="inputs ready", stderr=""
        ),
    )
    assert result["state"] == "input_required"
    assert "not an existing directory" in str(result["message"])

    (tmp_path / "boot").mkdir()
    result = prepare_am2_external_media(
        "am2-s19j",
        repo_root=tmp_path,
        builder_inputs={"artifacts": tmp_path / "boot"},
    )
    assert result["state"] == "input_required"
    assert "artifacts.manifest.json" in str(result["message"])

    _stage_s19j_artifacts(tmp_path / "boot")
    result = prepare_am2_external_media(
        "am2-s19j",
        repo_root=tmp_path,
        builder_inputs={"artifacts": tmp_path / "boot"},
        runner=lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="inputs ready", stderr=""
        ),
    )
    assert result["state"] == "inputs_verified_build_ready"
    assert result["success"] is True
    assert result["command"][-1] == "--validate-inputs-only"


def test_s19j_optional_paths_and_image_size_are_preflighted(tmp_path: Path) -> None:
    _stage_builder(tmp_path, "am2-s19j")
    artifacts = _stage_s19j_artifacts(tmp_path / "boot")

    result = prepare_am2_external_media(
        "am2-s19j",
        repo_root=tmp_path,
        builder_inputs={
            "artifacts": artifacts,
            "payload_tar": tmp_path / "missing.tar",
            "size_mb": "$(unsafe)",
        },
    )

    assert result["state"] == "input_required"
    assert "payload_tar is not an existing file" in str(result["message"])
    assert "size_mb must be a base-10 integer" in str(result["message"])


def test_execute_accepts_only_complete_hash_bound_image(tmp_path: Path) -> None:
    target = "am2-s17p"
    _stage_builder(tmp_path, target)

    def runner(command, **kwargs):
        _write_valid_image_and_manifest(tmp_path, target)
        return subprocess.CompletedProcess(command, 0, stdout="built", stderr="")

    result = prepare_am2_external_media(
        target, execute=True, repo_root=tmp_path, runner=runner
    )
    assert result["success"] is True
    assert result["state"] == "artifact_built"
    assert len(str(result["image_sha256"])) == 64
    assert result["block_device_write"] == "none"


@pytest.mark.parametrize(
    ("mutation", "message"),
    [
        (lambda doc: doc.update(image_sha256="0" * 64), "SHA256"),
        (
            lambda doc: doc.update(persistent_install_authorized=True),
            "persistent_install_authorized",
        ),
        (lambda doc: doc.update(boot_artifacts_complete=False), "complete"),
    ],
)
def test_execute_refuses_manifest_overclaim_or_drift(
    tmp_path: Path, mutation, message: str
) -> None:
    target = "am2-s19pro"
    _stage_builder(tmp_path, target)

    def runner(command, **kwargs):
        _write_valid_image_and_manifest(tmp_path, target)
        manifest = Path(f"{tmp_path / AM2_MEDIA_SPECS[target].image_relative}.manifest.json")
        document = json.loads(manifest.read_text(encoding="utf-8"))
        mutation(document)
        manifest.write_text(json.dumps(document), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="built", stderr="")

    result = prepare_am2_external_media(
        target, execute=True, repo_root=tmp_path, runner=runner
    )
    assert result["success"] is False
    assert result["state"] == "manifest_refused"
    assert message in str(result["message"])


def test_legacy_s19j_manifest_cannot_add_install_authority(tmp_path: Path) -> None:
    target = "am2-s19j"
    _stage_builder(tmp_path, target)
    artifacts = _stage_s19j_artifacts(tmp_path / "boot")

    def runner(command, **kwargs):
        _write_valid_image_and_manifest(
            tmp_path, target, build_token=_build_token(command)
        )
        manifest = Path(
            f"{tmp_path / AM2_MEDIA_SPECS[target].image_relative}.manifest.json"
        )
        document = json.loads(manifest.read_text(encoding="utf-8"))
        document["nand_mutation_authorized"] = True
        manifest.write_text(json.dumps(document), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="built", stderr="")

    result = prepare_am2_external_media(
        target,
        execute=True,
        repo_root=tmp_path,
        builder_inputs={"artifacts": artifacts},
        runner=runner,
    )

    assert result["state"] == "manifest_refused"
    assert "nand_mutation_authorized" in str(result["message"])


def test_s19j_successful_noop_cannot_reuse_stale_outputs(tmp_path: Path) -> None:
    target = "am2-s19j"
    _stage_builder(tmp_path, target)
    artifacts = _stage_s19j_artifacts(tmp_path / "boot")
    _write_valid_image_and_manifest(tmp_path, target, build_token="old-token")

    def runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout="no-op", stderr="")

    result = prepare_am2_external_media(
        target,
        execute=True,
        repo_root=tmp_path,
        builder_inputs={"artifacts": artifacts},
        runner=runner,
    )

    assert result["success"] is False
    assert result["state"] == "stale_output_refused"
    assert result["fresh_output_state"] == "stale"
    assert "without replacing prior image and manifest" in str(result["message"])


def test_s19j_success_without_outputs_is_typed_builder_noop(tmp_path: Path) -> None:
    target = "am2-s19j"
    _stage_builder(tmp_path, target)
    artifacts = _stage_s19j_artifacts(tmp_path / "boot")

    def runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout="no-op", stderr="")

    result = prepare_am2_external_media(
        target,
        execute=True,
        repo_root=tmp_path,
        builder_inputs={"artifacts": artifacts},
        runner=runner,
    )

    assert result["success"] is False
    assert result["state"] == "builder_no_output"
    assert result["fresh_output_state"] == "missing"
    assert "without producing image and manifest" in str(result["message"])


def test_s19j_fresh_manifest_must_bind_this_build_invocation(tmp_path: Path) -> None:
    target = "am2-s19j"
    _stage_builder(tmp_path, target)
    artifacts = _stage_s19j_artifacts(tmp_path / "boot")

    def runner(command, **kwargs):
        _write_valid_image_and_manifest(
            tmp_path, target, build_token="wrong-invocation-token"
        )
        return subprocess.CompletedProcess(command, 0, stdout="built", stderr="")

    result = prepare_am2_external_media(
        target,
        execute=True,
        repo_root=tmp_path,
        builder_inputs={"artifacts": artifacts},
        runner=runner,
    )

    assert result["state"] == "manifest_refused"
    assert result["fresh_output_state"] == "fresh"
    assert "build token is stale" in str(result["message"])


def test_s19j_manifest_requires_exact_input_provenance(tmp_path: Path) -> None:
    target = "am2-s19j"
    _stage_builder(tmp_path, target)
    artifacts = _stage_s19j_artifacts(tmp_path / "boot")

    def runner(command, **kwargs):
        _write_valid_image_and_manifest(
            tmp_path, target, build_token=_build_token(command)
        )
        manifest = Path(
            f"{tmp_path / AM2_MEDIA_SPECS[target].image_relative}.manifest.json"
        )
        document = json.loads(manifest.read_text(encoding="utf-8"))
        del document["artifact_provenance"]["devicetree.dtb"]
        manifest.write_text(json.dumps(document), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="built", stderr="")

    result = prepare_am2_external_media(
        target,
        execute=True,
        repo_root=tmp_path,
        builder_inputs={"artifacts": artifacts},
        runner=runner,
    )

    assert result["state"] == "manifest_refused"
    assert "provenance for devicetree.dtb" in str(result["message"])


def test_explicit_am2_inputs_and_output_are_forwarded(tmp_path: Path) -> None:
    _stage_builder(tmp_path, "am2-s19pro")
    for name in ("rootfs.squashfs", "dcentrald"):
        (tmp_path / name).write_bytes(b"local input")
    output = tmp_path / "candidates" / "selected.img"
    commands = []

    def runner(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="verified", stderr="")

    result = prepare_am2_external_media("am2-s19pro", repo_root=tmp_path,
        builder_inputs={"rootfs": "rootfs.squashfs", "runtime": "dcentrald", "output": str(output)},
        runner=runner)
    assert result["success"] and result["image_path"] == str(output)
    assert commands[0][-7:] == ["--verify-donor-only", "--rootfs", str(tmp_path / "rootfs.squashfs"),
                               "--runtime", str(tmp_path / "dcentrald"), "--output", str(output)]
