"""CV1835 /nvdata preparation remains local-only and fail-closed."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from dcent_toolbox.core.cv1835_nvdata_prep import (
    ADMITTED_RUNTIME_HELPER,
    ADMITTED_SOURCE_RUNTIME,
    Cv1835OpenRuntimeEvidence,
    Cv1835PreparationRefused,
    MAX_RUNTIME_CONFIG_BYTES,
    plan_cv1835_nvdata_runtime_preparation,
    prepare_cv1835_nvdata_runtime_bundle,
)


def _exact_evidence() -> Cv1835OpenRuntimeEvidence:
    return Cv1835OpenRuntimeEvidence(
        board_target="cv1835-s19jpro",
        soc="cv1835",
        source_runtime=ADMITTED_SOURCE_RUNTIME,
        root_shell=True,
        emmc_device="/dev/mmcblk0",
        config_partition="/dev/mmcblk0p5",
        nvdata_partition="/dev/mmcblk0p7",
        nvdata_mount="/nvdata",
        nvdata_filesystem="ext4",
        anthillos_runtime_helper=ADMITTED_RUNTIME_HELPER,
    )


def test_exact_plan_is_runtime_preparation_not_install() -> None:
    plan = plan_cv1835_nvdata_runtime_preparation(_exact_evidence())

    assert plan["capability_state"] == "exact_open_runtime_observed"
    assert plan["capability_blockers"] == []
    assert plan["operation_kind"] == "cv1835-runtime-preparation"
    assert plan["proof_scope"] == "local_artifact_only"
    assert plan["device_contact"] == "none"
    assert plan["execution_state"] == "not_started"
    assert plan["install_authorized"] is False
    assert plan["persistent_install_proven"] is False
    assert plan["policy_blockers"]

    serialized = json.dumps(plan)
    for forbidden in ("GPT mutation", "FIP mutation", "boot.img mutation"):
        assert forbidden in serialized


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("board_target", "cv1835-s21"),
        ("soc", "a113d"),
        ("source_runtime", "stock-bitmain"),
        ("root_shell", False),
        ("emmc_device", "/dev/mmcblk1"),
        ("config_partition", "/dev/mmcblk0p6"),
        ("nvdata_partition", "/dev/mmcblk0p6"),
        ("nvdata_mount", "/mnt/nvdata"),
        ("nvdata_filesystem", "f2fs"),
        ("anthillos_runtime_helper", "unknown"),
    ],
)
def test_every_identity_and_capability_mismatch_refuses_bundle(
    tmp_path: Path, field: str, value: object
) -> None:
    payload = tmp_path / "dcentrald-input"
    payload.write_bytes(b"runtime")
    evidence = replace(_exact_evidence(), **{field: value})
    output = tmp_path / "candidate"

    with pytest.raises(Cv1835PreparationRefused, match="capability mismatch"):
        prepare_cv1835_nvdata_runtime_bundle(
            payload_path=payload,
            output_dir=output,
            evidence=evidence,
        )

    assert not output.exists()


def test_bundle_binds_payload_config_and_keeps_execution_refused(
    tmp_path: Path,
) -> None:
    payload = tmp_path / "dcentrald-input"
    config = tmp_path / "runtime.json"
    payload.write_bytes(b"cv1835-runtime-payload")
    config.write_text('{"profile":"safe"}\n', encoding="utf-8")

    result = prepare_cv1835_nvdata_runtime_bundle(
        payload_path=payload,
        config_path=config,
        output_dir=tmp_path / "candidate",
        evidence=_exact_evidence(),
    )

    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert result.device_contact == "none"
    assert result.execution_state == "not_started"
    assert result.install_authorized is False
    assert manifest["bundle_state"] == "prepared_for_explicit_open_runtime_staging"
    assert manifest["candidate_target_root"] == "/nvdata/anthillos"
    assert [item["name"] for item in manifest["files"]] == [
        "dcentrald",
        "dcentos-runtime.json",
    ]
    for item in manifest["files"]:
        staged = result.output_dir / item["name"]
        assert item["size"] == staged.stat().st_size
        assert item["sha256"] == hashlib.sha256(staged.read_bytes()).hexdigest()
    assert [item["mode"] for item in manifest["files"]] == ["0755", "0600"]
    if os.name != "nt":
        assert (result.output_dir / "dcentrald").stat().st_mode & 0o777 == 0o755
        assert (
            result.output_dir / "dcentos-runtime.json"
        ).stat().st_mode & 0o777 == 0o600

    all_text = result.manifest_path.read_text(encoding="utf-8")
    assert "external reinjection is required after power cycle" in all_text
    assert "read back every published file" in all_text
    assert '"automatic_reinjection_supported": false' in all_text
    assert '"daemon_start_supported": false' in all_text


def test_empty_payload_is_refused_before_output_creation(tmp_path: Path) -> None:
    payload = tmp_path / "empty"
    payload.touch()
    output = tmp_path / "candidate"

    with pytest.raises(Cv1835PreparationRefused, match="must not be empty"):
        prepare_cv1835_nvdata_runtime_bundle(
            payload_path=payload,
            output_dir=output,
            evidence=_exact_evidence(),
        )

    assert not output.exists()


def test_oversized_config_is_refused_before_output_creation(tmp_path: Path) -> None:
    payload = tmp_path / "payload"
    payload.write_bytes(b"runtime")
    config = tmp_path / "oversized-config.json"
    with config.open("wb") as handle:
        handle.truncate(MAX_RUNTIME_CONFIG_BYTES + 1)
    output = tmp_path / "candidate"

    with pytest.raises(Cv1835PreparationRefused, match="safety limit"):
        prepare_cv1835_nvdata_runtime_bundle(
            payload_path=payload,
            config_path=config,
            output_dir=output,
            evidence=_exact_evidence(),
        )

    assert not output.exists()


def test_nonempty_output_is_refused_without_overwrite(tmp_path: Path) -> None:
    payload = tmp_path / "payload"
    payload.write_bytes(b"runtime")
    output = tmp_path / "candidate"
    output.mkdir()
    sentinel = output / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    with pytest.raises(Cv1835PreparationRefused, match="absent or an empty"):
        prepare_cv1835_nvdata_runtime_bundle(
            payload_path=payload,
            output_dir=output,
            evidence=_exact_evidence(),
        )

    assert sentinel.read_text(encoding="utf-8") == "keep"
