"""Hermetic signed S9 fleet custody; no network, miner or physical devices."""
import argparse
import asyncio
import json
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core import installer as i
from dcent_toolbox.unlocks import s9_stock95_host as h
from tests import test_s9_stock95_host as host_fixtures
from tests.test_s9_stock95_host import (
    MAC, OLD_BOOT, Transport, plan_for, status_for,
)

signed_package = host_fixtures.signed_package


async def forbidden(*args, **kwargs):
    raise AssertionError("No old ladder, generic telemetry, writer or target contact allowed")


def run(package, plan, **kwargs):
    async def create(*args, **kw):return plan
    return asyncio.run(ota._run_fleet_ota(
        [plan.miner], package=package, password="", artifact_dir=plan.artifact_dir,
        accept_am2_persistent_beta=False, am2_recovery_staged=False,
        accept_unsigned_package_lab_only=True, expected_metadata={"version": "fixture-2"},
        signature_status="signed", concurrency=1, show_progress=False,
        create_plan_fn=kwargs.pop("create_plan_fn", create), observe_fn=forbidden,
        ladder_probe_fn=forbidden, **kwargs,
    ))[0]


@pytest.mark.parametrize("bad_post", [False, True])
def test_real_executor_owner_runs_once_without_old_ladder_ack(signed_package, monkeypatch, tmp_path, bad_post):
    package = signed_package();verified = h.verify_stock95_package(package)
    plan = plan_for(package, tmp_path);transport = Transport(verified, bad_post=bad_post)
    async def connect(*args):return transport
    async def no_wait(*args):pass
    monkeypatch.setattr(h, "_transport", connect)
    monkeypatch.setattr(h.asyncio, "sleep", no_wait)
    monkeypatch.setattr(i, "write_target_sysupgrade", forbidden)
    result = run(package, plan, ack_no_ladder=False)
    assert transport.launches == 1
    assert result.success is not bad_post
    assert result.data["rail"] == "dcentos_fleet_s9_stock95_capsule"
    row = ota._fleet_update_rows([result])[0]
    assert "same_instance_safeoff" in row["verification_plan"]
    if bad_post:
        assert row["ota_state"] == ota.OTA_STATE_UNKNOWN_AFTER_UPLOAD
        assert row["rollback_state"] == "indeterminate_do_not_relaunch"
        assert row["protection_state"] == "attestation_required"
        assert "original slot still active" not in row["detail"]
    else:
        assert row["verification_state"] == "new_boot_healthy_committed"
        assert row["proof_scope"] == "stock95_new_boot_exact_transaction_health_env"
        assert row["protection_state"] == "healthy_committed_ladder_verified"
        assert row["flipped_slot"] == "2"
        assert row["ota_state"] != ota.OTA_STATE_EXPECTED_VERSION_OBSERVED


@pytest.mark.parametrize("change", [{"initialize_inactive": False}, {"storage_profile": "foreign"}])
def test_signed_but_wrong_authority_refuses_before_planner_even_with_ack(signed_package, tmp_path, change):
    package = signed_package(changes=change);plan = plan_for(package, tmp_path)
    result = run(package, plan, create_plan_fn=forbidden, execute_install_fn=forbidden, ack_no_ladder=True)
    assert not result.success
    assert result.data["proof_scope"] == "stock95_authority_refused_no_contact"


@pytest.mark.parametrize("fault", ["old-writer", "string-only-plan", "foreign-source", "missing-capability"])
def test_profile_cannot_escape_to_old_writer_or_masquerade_as_owner(signed_package, tmp_path, fault):
    package = signed_package();plan = plan_for(package, tmp_path)
    if fault == "old-writer":plan.method = i.InstallMethod.TARGET_SYSUPGRADE
    if fault == "foreign-source":plan.source_firmware = "braiinsos"
    if fault == "missing-capability":plan.available_capabilities.remove("stock95-signed-capsule")
    if fault == "string-only-plan":
        plan = SimpleNamespace(miner=plan.miner, artifact_dir=plan.artifact_dir,
                               method="s9_stock95_sysupgrade", planner_outcome="supported")
    result = run(package, plan, execute_install_fn=forbidden, ack_no_ladder=True)
    assert not result.success and result.data["proof_scope"] == "stock95_owner_refused_no_write"


def test_method_without_signed_profile_never_launches(signed_package, tmp_path):
    plan = plan_for(signed_package(), tmp_path)
    result = run(SimpleNamespace(manifest_bytes=b""), plan, execute_install_fn=forbidden)
    assert not result.success and result.data["proof_scope"] == "stock95_owner_refused_no_write"


@pytest.mark.parametrize("stage1_log", ["", "DCENT_STOCK95_ENV_COMMITTED nonce=" + "a" * 64])
def test_plain_success_or_flip_sentinel_never_proves_newboot(signed_package, tmp_path, stage1_log):
    package = signed_package();plan = plan_for(package, tmp_path)
    async def execute(*args, **kwargs):
        return i.InstallResult(success=True, plan=plan, stage1_log=stage1_log)
    result = run(package, plan, execute_install_fn=execute)
    assert not result.success
    assert result.data["protection_state"] == "attestation_required"
    assert result.data["rollback_state"] == "indeterminate_do_not_relaunch"


def owner_outcome(package):
    verified = h.verify_stock95_package(package);nonce = "a" * 64
    status = status_for(verified, nonce)
    return {"profile": h.PROFILE, "match": True, "request_nonce": nonce, "launch_attempted": True,
            "stage": "new_boot_verified", "expected_sha256": verified.archive_sha256,
            "manifest_sha256": verified.manifest_sha256,
            "source": {"slot": 1, "boot_id": OLD_BOOT, "mac": MAC},
            "healthy_receipt": status["receipt"], "verified_boot_id": status["boot_id"], "verified_slot": 2}


@pytest.mark.parametrize("fault", ["archive", "manifest", "nonce", "same-boot", "payload", "unknown-health"])
def test_fleet_rejects_owner_result_from_another_transaction(signed_package, tmp_path, fault):
    package = signed_package();plan = plan_for(package, tmp_path);outcome = owner_outcome(package)
    if fault == "archive":outcome["expected_sha256"] = "b" * 64
    if fault == "manifest":outcome["manifest_sha256"] = "b" * 64
    if fault == "nonce":outcome["request_nonce"] = "b" * 64
    if fault == "same-boot":outcome["verified_boot_id"] = OLD_BOOT
    if fault == "payload":outcome["healthy_receipt"]["transaction"]["payloads"] = {}
    if fault == "unknown-health":outcome["healthy_receipt"]["health"]["verdict"] = "unknown"
    async def execute(*args, **kwargs):
        return i.InstallResult(success=True, plan=plan, stage1_log=json.dumps(outcome))
    result = run(package, plan, execute_install_fn=execute)
    assert not result.success and result.data["protection_state"] == "attestation_required"


def test_executor_exception_is_indeterminate_and_never_repeated(signed_package, tmp_path):
    package = signed_package();plan = plan_for(package, tmp_path);calls = []
    async def execute(*args, **kwargs):
        calls.append(1);raise ConnectionError("disconnect after owner launch")
    result = run(package, plan, execute_install_fn=execute)
    assert calls == [1]
    assert result.data["ota_state"] == ota.OTA_STATE_UNKNOWN_AFTER_UPLOAD
    assert result.data["rollback_state"] == "indeterminate_do_not_relaunch"


@pytest.mark.parametrize("dry_run", [False, True])
def test_cli_local_plan_keeps_protection_attestation_required(signed_package, monkeypatch, tmp_path, capsys, dry_run):
    package = signed_package()
    path = tmp_path / "package.tar";path.write_bytes(package.verified_source_archive_bytes())
    monkeypatch.setattr(ota, "get_targets", lambda args: [plan_for(package, tmp_path).miner])
    from dcent_toolbox.core.install_package import InstallPackage
    monkeypatch.setattr(InstallPackage, "load", staticmethod(lambda path: package))
    monkeypatch.setattr(package, "validate", lambda: [])
    monkeypatch.setattr(ota, "_run_fleet_ota", forbidden)
    ota.run_update_fleet(argparse.Namespace(package=str(path), output_format="json", dry_run=dry_run, yes=False))
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["protection_state"] == "attestation_required"
    assert row["ota_state"] == (ota.OTA_STATE_DRY_RUN_READY if dry_run else ota.OTA_STATE_CONFIRMATION_REQUIRED)
    assert "attestation_required" in row["detail"] and "V1-V14" not in row["detail"]
