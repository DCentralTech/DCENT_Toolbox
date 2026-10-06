# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""No-contact tests for CV1835 component preparation and BCB100 stops."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess

import pytest

from dcent_toolbox.core import cv1835_bcb100_recovery_plan as recovery
from dcent_toolbox.core.cv1835_bcb100_recovery_plan import (
    Cv1835Bcb100RecoveryPlanError,
    plan_bcb100_recovery_bootstrap,
    plan_cv1835_recovery_transaction,
    prepare_cv1835_recovery_workspace,
)


# Linked worktrees keep the held corpus in the main tree. Outputs still use
# tmp_path in this worktree; this root is passed only as a read-only input.
REPO_ROOT = Path(os.environ.get("DCENT_TEST_HELD_ROOT", Path(__file__).resolve().parents[3]))
S19K_EVIDENCE_ID = "cv-s19kpro-stock-sd2nand-components"


@pytest.fixture(scope="module")
def s19k_plan():
    return plan_cv1835_recovery_transaction(
        REPO_ROOT, evidence_id=S19K_EVIDENCE_ID
    )


def test_plan_binds_exact_cimg_and_stock_partition_semantics(s19k_plan) -> None:
    assert s19k_plan.model == "Antminer S19k Pro"
    assert s19k_plan.model_key == "s19kpro"
    assert s19k_plan.state == "exact-components-prepared-transaction-blocked"
    assert s19k_plan.proof_scope == "local_artifact_only"

    components = {item.component: item for item in s19k_plan.components}
    assert set(components) == {
        "partition_emmc_miner.xml",
        "gpt.img",
        "fip.bin",
        "ramboot.itb",
        "boot.emmc",
        "minerfs.gz",
        "sig.bin",
    }
    assert (
        components["boot.emmc"].cimg_destination_lba,
        components["boot.emmc"].evidenced_stock_partition,
    ) == (8192, "/dev/mmcblk0p1")
    assert (
        components["minerfs.gz"].cimg_destination_lba,
        components["minerfs.gz"].evidenced_stock_partition,
    ) == (43008, "/dev/mmcblk0p3")
    assert (
        components["sig.bin"].cimg_destination_lba,
        components["sig.bin"].evidenced_stock_partition,
    ) == (108544, "/dev/mmcblk0p4")
    assert components["gpt.img"].cimg_destination_lba == 0
    assert components["gpt.img"].disposition == "blocked-boot-chain-component"
    assert components["fip.bin"].disposition == "blocked-boot-chain-component"
    assert components["ramboot.itb"].disposition == "blocked-bootstrap-component"
    assert all(item.write_authorized is False for item in components.values())


def test_bootstrap_sources_prove_limits_not_an_install_route(s19k_plan) -> None:
    sources = {item.role: item for item in s19k_plan.bootstrap_sources}

    assert set(sources) == {
        "stock-signed-update-semantics",
        "external-power-cycle-reinjection",
    }
    assert "no backup or readback" in sources["stock-signed-update-semantics"].proof
    assert "not a local boot hook" in sources[
        "external-power-cycle-reinjection"
    ].proof
    assert any("cvi_burn" in item for item in s19k_plan.blockers)
    assert any("fip.bin" in item for item in s19k_plan.blockers)
    assert any("does not prove a local boot hook" in item for item in s19k_plan.blockers)
    assert s19k_plan.device_contact == "none"
    assert s19k_plan.network_contact == "none"
    assert s19k_plan.install_authorized is False
    assert s19k_plan.recovery_write_authorized is False
    assert s19k_plan.raw_device_reachable is False


def test_workspace_materializes_exact_read_only_components_and_manifest(
    tmp_path: Path,
) -> None:
    result = prepare_cv1835_recovery_workspace(
        workspace_root=REPO_ROOT,
        evidence_id="cv-s19pro-stock-sd2nand-components",
        output_dir=tmp_path / "cv-analysis",
    )

    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    assert result.state == "local_artifact_only"
    assert result.device_contact == "none"
    assert manifest["model"] == "Antminer S19 Pro"
    assert manifest["standalone_sd_disk_image"] is False
    assert manifest["install_authorized"] is False
    assert manifest["recovery_write_authorized"] is False
    assert manifest["raw_device_reachable"] is False
    assert len(manifest["files"]) == 7
    for item in manifest["files"]:
        output = result.output_dir / item["name"]
        assert output.is_file()
        assert item["size"] == output.stat().st_size
        assert item["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
        assert item["write_authorized"] is False
        if os.name != "nt":
            assert output.stat().st_mode & 0o777 == 0o400
    assert result.manifest_path.name == "manifest.json"
    assert result.manifest_path.stat().st_size > 0


def test_existing_output_is_refused_without_overwrite(tmp_path: Path) -> None:
    output = tmp_path / "existing"
    output.mkdir()
    sentinel = output / "keep.txt"
    sentinel.write_text("keep", encoding="utf-8")

    with pytest.raises(Cv1835Bcb100RecoveryPlanError, match="must be absent"):
        prepare_cv1835_recovery_workspace(
            workspace_root=REPO_ROOT,
            evidence_id=S19K_EVIDENCE_ID,
            output_dir=output,
        )

    assert sentinel.read_text(encoding="utf-8") == "keep"


def test_unknown_evidence_id_refuses_before_output_creation(tmp_path: Path) -> None:
    output = tmp_path / "never-created"

    with pytest.raises(Cv1835Bcb100RecoveryPlanError, match="unknown exact"):
        prepare_cv1835_recovery_workspace(
            workspace_root=REPO_ROOT,
            evidence_id="cv1835-family-generic",
            output_dir=output,
        )

    assert not output.exists()


def test_no_contact_helper_or_block_execution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden(*args, **kwargs):
        raise AssertionError("recovery preparation attempted external execution")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)

    result = plan_cv1835_recovery_transaction(
        REPO_ROOT,
        evidence_id="cv-t21-held-unlock-components",
    )

    assert result.execution_state == "not_started"
    assert result.raw_device_reachable is False
    assert all(item.write_authorized is False for item in result.components)


def test_tampered_stock_semantics_are_refused(tmp_path: Path) -> None:
    update_destination = tmp_path / recovery._STOCK_UPDATE_SCRIPT
    phoenix_destination = tmp_path / recovery._PHOENIX_ARCHIVE
    update_destination.parent.mkdir(parents=True)
    phoenix_destination.parent.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / recovery._STOCK_UPDATE_SCRIPT, update_destination)
    shutil.copy2(REPO_ROOT / recovery._PHOENIX_ARCHIVE, phoenix_destination)
    update_destination.write_bytes(update_destination.read_bytes() + b"\n# changed\n")

    with pytest.raises(Cv1835Bcb100RecoveryPlanError, match="SHA256 mismatch"):
        recovery._inspect_bootstrap_sources(tmp_path)


def test_bcb100_plan_stops_before_build_or_media_write() -> None:
    plan = plan_bcb100_recovery_bootstrap(REPO_ROOT)

    assert plan["board_target"] == "bcb100-s19jpro"
    assert plan["state"] == "held-source-bootstrap-incomplete"
    assert plan["proof_scope"] == "local_artifact_only"
    assert "one initial commit" in plan["history_ceiling"]
    assert plan["expected_bos_artifacts"]
    assert plan["artifact_generation_authorized"] is False
    assert plan["external_media_write_authorized"] is False
    assert plan["persistent_storage_write_authorized"] is False
    assert plan["raw_device_reachable"] is False
    assert plan["device_contact"] == "none"
    assert plan["network_contact"] == "none"
