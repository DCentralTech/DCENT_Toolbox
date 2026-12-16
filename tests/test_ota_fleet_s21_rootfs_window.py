"""Tests for the S21-class Amlogic rootfs-window rail on `dcent ota update-fleet`.

2026-08-15: the fleet OTA rail was A/B-sysupgrade-only
(``FLEET_OTA_INSTALL_METHODS = {"target_sysupgrade"}``), so every
S21 / S21 Pro / S21 XP / S19k-class Amlogic plan was refused with
``ota_state=blocked`` even though the guarded rootfs-window writer
(``write_amlogic_rootfs_window`` behind root SSH + restore-verified
artifact + signed package) is fully wired through
``create_install_plan`` / ``execute_install``.

These tests pin the extended rail:
* ``amlogic_rootfs_window`` plans now execute through the SAME installer
  seams (no gate is relaxed here — the planner stays the authority).
* Success honestly terminates at ``write_verified_readback``: the writer
  wrote mtd5 + read back byte-verified and NEVER reboots, so
  ``expected_version_observed`` is impossible at command time and telemetry
  is intentionally NOT probed.
* Readback mismatch reports ``readback_mismatch_do_not_reboot`` with the
  stock-backup-retained rollback fact.
* Planner refusals (missing artifact / root SSH / signature) stay
  ``blocked`` — the fail-closed boundary is unchanged.
* The A/B ``target_sysupgrade`` rail is regression-pinned unchanged.
* The VNish-AML acceptance flag passes through to ``create_install_plan``.

All tests inject fakes for the installer seams — NO live miner is contacted.
"""

from __future__ import annotations

from pathlib import Path

import argparse
import asyncio
import csv
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core.miner import Miner


# ----------------------------------------------------------------------
# Fakes — never contact a live miner
# ----------------------------------------------------------------------


class _FakePlan:
    def __init__(
        self,
        *,
        blocked=False,
        outcome="supported",
        blockers=None,
        method="amlogic_rootfs_window",
    ):
        self._blocked = blocked
        self.planner_outcome = outcome
        self.blockers = blockers or []
        self.method = method

    @property
    def is_blocked(self):
        return self._blocked


class _FakeResult:
    def __init__(self, *, success, post_verify="", error="", stage1_log=""):
        self.success = success
        self.post_verify = post_verify
        self.error = error
        self.stage1_log = stage1_log


class _FakeManifest:
    def __init__(self, version="", board_target="", model=""):
        self.version = version
        self.board_target = board_target
        self.model = model
        self.device_model = model


class _FakePackage:
    def __init__(
        self, *, signature_status="signed", errors=None, manifest=None, self_update_denied=False
    ):
        self._signature_status = signature_status
        self._errors = errors or []
        self.manifest = manifest or _FakeManifest()
        self.self_update_denied = self_update_denied

    @property
    def signature_status(self):
        return self._signature_status

    def validate(self):
        return list(self._errors)


def _patch_package(monkeypatch, package):
    import dcent_toolbox.core.install_package as ipkg

    def load(path):
        package.source_path = str(path)
        package.source_archive_bytes = Path(path).read_bytes()
        return package

    monkeypatch.setattr(ipkg.InstallPackage, "load", staticmethod(load))


def _ns(**kwargs):
    return argparse.Namespace(**kwargs)


def _run_fleet(**kwargs):
    """Directly drive _run_fleet_ota with injectable seams (no CLI surface)."""

    miners = kwargs.pop("miners", [Miner(ip="10.0.0.21")])
    package = kwargs.pop("package", _FakePackage())
    return asyncio.run(
        ota._run_fleet_ota(
            miners,
            package=package,
            password="",
            artifact_dir=kwargs.pop("artifact_dir", ""),
            accept_am2_persistent_beta=False,
            am2_recovery_staged=False,
            accept_unsigned_package_lab_only=False,
            expected_metadata=kwargs.pop("expected_metadata", {}),
            signature_status="signed",
            concurrency=2,
            show_progress=False,
            **kwargs,
        )
    )


# ----------------------------------------------------------------------
# Rail admission
# ----------------------------------------------------------------------


def test_fleet_ota_install_methods_include_amlogic_rootfs_window():
    assert "target_sysupgrade" in ota.FLEET_OTA_INSTALL_METHODS
    assert "amlogic_rootfs_window" in ota.FLEET_OTA_INSTALL_METHODS


def test_write_verified_state_maps_to_upload_accepted_ladder():
    assert ota._fleet_proof_ladder_state(ota.OTA_STATE_WRITE_VERIFIED) == "upload_accepted"
    assert ota._fleet_status_plain(ota.OTA_STATE_WRITE_VERIFIED) == "WRITTEN"


def test_package_ota_rail_detects_amlogic_board_targets():
    amlogic = _FakePackage(manifest=_FakeManifest(board_target="am3-s21"))
    assert ota._package_ota_rail(amlogic) == "rootfs_window"
    assert ota._package_ota_rail(
        _FakePackage(manifest=_FakeManifest(board_target="am3-s21pro"))
    ) == "rootfs_window"
    assert ota._package_ota_rail(
        _FakePackage(manifest=_FakeManifest(board_target="am3-s21xp"))
    ) == "rootfs_window"
    assert ota._package_ota_rail(
        _FakePackage(manifest=_FakeManifest(board_target="am3-t21"))
    ) == "blocked"
    assert ota._package_ota_rail(
        _FakePackage(manifest=_FakeManifest(board_target="am3-s19k"))
    ) == "blocked"
    # Zynq A/B and BB SD-card packages are NOT rootfs-window packages.
    assert (
        ota._package_ota_rail(_FakePackage(manifest=_FakeManifest(board_target="am2-s19j")))
        == "ab_sysupgrade"
    )
    assert (
        ota._package_ota_rail(_FakePackage(manifest=_FakeManifest(board_target="am1-s9")))
        == "ab_sysupgrade"
    )
    assert (
        ota._package_ota_rail(
            _FakePackage(manifest=_FakeManifest(board_target="am3-bb-s19jpro"))
        )
        == "ab_sysupgrade"
    )


# ----------------------------------------------------------------------
# Successful rootfs-window write → write_verified_readback (honest terminal)
# ----------------------------------------------------------------------


def test_amlogic_plan_success_is_write_verified_readback():
    observed_probes: list[Any] = []

    async def _observe(miner):  # pragma: no cover - must not be called
        observed_probes.append(miner)
        return {"version": "9.9.9"}

    async def _execute(miner, plan, package, password=""):
        assert plan.method == "amlogic_rootfs_window"
        return _FakeResult(
            success=True,
            post_verify="Amlogic rootfs window write/readback verified; reboot not sent",
        )

    results = _run_fleet(
        create_plan_fn=_plan_factory(method="amlogic_rootfs_window"),
        execute_install_fn=_execute,
        observe_fn=_observe,
    )

    assert len(results) == 1
    data = results[0].data
    assert results[0].success is True
    assert data["ota_state"] == ota.OTA_STATE_WRITE_VERIFIED
    assert data["proof_ladder_state"] == "upload_accepted"
    assert data["upload_state"] == ota.OTA_UPLOAD_ACCEPTED
    assert data["rail"] == "dcentos_fleet_rootfs_window"
    assert data["proof_scope"] == "rootfs_window_write_verified_readback_no_reboot"
    assert data["rollback_state"] == "not_rebooted_stock_backup_retained"
    assert "reboot NOT sent" in data["detail"]
    # HONESTY: telemetry is intentionally NOT probed on this rail — the
    # writer never reboots, so no observed version could be trusted.
    assert observed_probes == []


def test_amlogic_readback_mismatch_reports_do_not_reboot():
    async def _execute(miner, plan, package, password=""):
        return _FakeResult(
            success=False,
            error="Amlogic rootfs-window write readback mismatched. Do not reboot.",
        )

    results = _run_fleet(
        create_plan_fn=_plan_factory(method="amlogic_rootfs_window"),
        execute_install_fn=_execute,
    )

    assert len(results) == 1
    assert results[0].success is False
    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_FAILED
    assert data["verification_state"] == "readback_mismatch_do_not_reboot"
    assert data["proof_scope"] == "rootfs_window_failed_no_reboot"
    assert data["rollback_state"] == "not_rebooted_stock_backup_retained"
    assert "reboot NOT sent" in data["detail"]


def test_amlogic_generic_failure_keeps_fail_closed_facts():
    failure = _FakeResult(success=False, error="root SSH lost mid-write")
    async def _execute(miner, plan, package, password=""):
        return failure

    results = _run_fleet(
        create_plan_fn=_plan_factory(method="amlogic_rootfs_window"),
        execute_install_fn=_execute,
    )

    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_FAILED
    assert data["verification_state"] == "flash_failed"
    assert data["rollback_state"] == "not_rebooted_stock_backup_retained"
    failure.write_outcome = "indeterminate"
    uncertain, = _run_fleet(create_plan_fn=_plan_factory(method="amlogic_rootfs_window"),
                            execute_install_fn=_execute)
    assert uncertain.data["ota_state"] == ota.OTA_STATE_FAILED
    assert uncertain.data["verification_state"] == "indeterminate_do_not_retry_or_reboot"
    assert "Confirm the writer has stopped" in uncertain.data["detail"]


# ----------------------------------------------------------------------
# Planner refusal stays blocked (fail-closed boundary unchanged)
# ----------------------------------------------------------------------


def test_amlogic_blocked_plan_never_reaches_execute():
    async def _execute(miner, plan, package, password=""):  # pragma: no cover
        raise AssertionError("blocked plan reached execute_install")

    results = _run_fleet(
        create_plan_fn=_plan_factory(
            method="amlogic_rootfs_window",
            blocked=True,
            blockers=["Persistent install blocked: restore_verified artifact required"],
        ),
        execute_install_fn=_execute,
    )

    data = results[0].data
    assert results[0].success is False
    assert data["ota_state"] == ota.OTA_STATE_BLOCKED
    assert data["upload_state"] == "not_attempted"
    assert data["proof_scope"] == "planner_refused_no_write"
    assert "restore_verified" in data["detail"]


def test_non_executable_amlogic_outcome_still_blocked():
    """An amlogic plan that didn't commit to a method (planner_outcome
    runtime-only / evidence-gap) must stay refused — the OTA rail only
    accepts executable persistent writers."""

    async def _execute(miner, plan, package, password=""):  # pragma: no cover
        raise AssertionError("non-executable plan reached execute_install")

    results = _run_fleet(
        create_plan_fn=_plan_factory(method="", outcome="evidence-gap"),
        execute_install_fn=_execute,
    )
    assert results[0].data["ota_state"] == ota.OTA_STATE_BLOCKED


# ----------------------------------------------------------------------
# A/B rail regression pin (unchanged behaviour)
# ----------------------------------------------------------------------


def test_ab_sysupgrade_success_still_climbs_to_expected_version_observed():
    async def _execute(miner, plan, package, password=""):
        return _FakeResult(
            success=True,
            post_verify="Slot 2 written + readback verified + env flipped",
            stage1_log='[4/5] U-Boot env updated: firmware=2',
        )

    async def _observe(miner):
        return {"version": "1.4.0", "board_target": "am2-s19j", "device_model": "S19j Pro"}

    async def _ladder_present(miner):
        # OTA-2 gate fake: the A/B target reports the auto-revert ladder.
        return ota.LADDER_POSTURE_PRESENT

    package = _FakePackage(
        manifest=_FakeManifest(version="1.4.0", board_target="am2-s19j", model="S19j Pro")
    )
    results = _run_fleet(
        package=package,
        expected_metadata={"version": "1.4.0", "board_target": "am2-s19j", "device_model": "S19j Pro"},
        create_plan_fn=_plan_factory(method="target_sysupgrade"),
        execute_install_fn=_execute,
        observe_fn=_observe,
        ladder_probe_fn=_ladder_present,
    )

    data = results[0].data
    assert data["ota_state"] == ota.OTA_STATE_EXPECTED_VERSION_OBSERVED
    assert data["rail"] == "dcentos_fleet_ab_sysupgrade"
    assert data["flipped_slot"] == "2"
    assert data["proof_scope"] == "expected_version_board_model_after_ab_flash"


# ----------------------------------------------------------------------
# CLI surface: flag pass-through + honest copy
# ----------------------------------------------------------------------


def _plan_factory(*, method="amlogic_rootfs_window", blocked=False, outcome="supported", blockers=None):
    plan = _FakePlan(method=method, blocked=blocked, outcome=outcome, blockers=blockers)

    async def _create(miner, package, **kwargs):
        _create.last_kwargs = kwargs  # type: ignore[attr-defined]
        return plan

    return _create


def test_vnish_aml_flag_passes_through_to_create_plan():
    package = _FakePackage()
    create_fn = _plan_factory(method="amlogic_rootfs_window")

    async def _execute(miner, plan, package, password=""):
        return _FakeResult(success=True, post_verify="rootfs window verified")

    asyncio.run(
        ota._run_fleet_ota(
            [Miner(ip="10.0.0.21")],
            package=package,
            password="",
            artifact_dir="/backups/s21",
            accept_am2_persistent_beta=False,
            am2_recovery_staged=False,
            accept_vnish_aml_rootfs_window=True,
            accept_unsigned_package_lab_only=False,
            expected_metadata={},
            signature_status="signed",
            concurrency=1,
            show_progress=False,
            create_plan_fn=create_fn,
            execute_install_fn=_execute,
        )
    )

    kwargs = getattr(create_fn, "last_kwargs", {})
    assert kwargs.get("accept_vnish_aml_rootfs_window") is True
    assert kwargs.get("artifact_dir") == "/backups/s21"


def test_update_fleet_parser_accepts_vnish_flag(capsys):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ota.register(sub)

    args = parser.parse_args(
        [
            "ota",
            "update-fleet",
            "10.0.0.21",
            "--package",
            "dcentos-sysupgrade-am3-s21.tar",
            "--accept-vnish-aml-rootfs-window",
        ]
    )
    assert args.accept_vnish_aml_rootfs_window is True

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["ota", "update-fleet", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "--accept-vnish-aml-rootfs-window" in help_text


def test_fleet_dry_run_amlogic_copy_mentions_rootfs_window(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "dcentos-sysupgrade-am3-s21.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    manifest = _FakeManifest(version="1.0.0", board_target="am3-s21", model="S21")
    _patch_package(monkeypatch, _FakePackage(manifest=manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.21")])

    args = _ns(
        output_format="json",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_vnish_aml_rootfs_window=False,
        accept_unsigned_package_lab_only=False,
        dry_run=True,
    )
    ota.run_update_fleet(args)

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["ota_state"] == ota.OTA_STATE_DRY_RUN_READY
    assert row["rail"] == "dcentos_fleet_rootfs_window"
    assert row["proof_scope"] == "future_rootfs_window_write_then_readback"
    assert "restore_verified_unit_backup -> rootfs_window_write -> readback_verify" in (
        row["verification_plan"]
    )
    assert "ab_sysupgrade_write" not in row["verification_plan"]
    assert "env flip" not in row["detail"]
    assert row["rollback_state"] == "not_attempted"
    assert "rootfs-window write" in row["detail"]
    assert "reboot" in row["detail"]


@pytest.mark.parametrize(
    ("board_target", "model"),
    [("am3-t21", "T21"), ("am3-s19k", "S19k Pro")],
)
def test_policy_denied_amlogic_fleet_ota_stops_before_plan_or_contact(
    tmp_path, monkeypatch, capsys, board_target, model
):
    pkg_file = tmp_path / f"dcentos-sysupgrade-{board_target}.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    manifest = _FakeManifest(version="1.0.0", board_target=board_target, model=model)
    _patch_package(monkeypatch, _FakePackage(manifest=manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.21")])

    args = _ns(
        output_format="json",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_vnish_aml_rootfs_window=False,
        accept_unsigned_package_lab_only=False,
        dry_run=True,
    )
    assert ota.run_update_fleet(args) == 2

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["ota_state"] == ota.OTA_STATE_BLOCKED
    assert row["confirmation_state"] == (
        ota.CONFIRMATION_STATE_NOT_APPLICABLE_POLICY_DENIED
    )
    assert row["success"] is False
    assert "no SSH, plan, write, reboot, or verification" in row["detail"]
    assert row["verification_plan"] == "local_package_validation"
    assert row["rollback_state"] == "not_attempted"


def test_fleet_confirmation_required_amlogic_copy_is_honest(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "dcentos-sysupgrade-am3-s21.tar"
    pkg_file.write_bytes(bytes(1024))  # two end-of-archive blocks
    manifest = _FakeManifest(version="1.0.0", board_target="am3-s21", model="S21")
    _patch_package(monkeypatch, _FakePackage(manifest=manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="10.0.0.21")])

    args = _ns(
        output_format="json",
        package=str(pkg_file),
        artifact_dir="",
        accept_am2_persistent_beta=False,
        accept_vnish_aml_rootfs_window=False,
        accept_unsigned_package_lab_only=False,
        dry_run=False,
    )
    ota.run_update_fleet(args)

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["ota_state"] == ota.OTA_STATE_CONFIRMATION_REQUIRED
    assert "rootfs-window" in row["detail"]
    assert "restore-verified" in row["detail"]
    assert "NO auto-reboot" in row["detail"] or "NOT sent" in row["detail"]


@pytest.mark.parametrize("dry_run", [True, False])
def test_first_install_package_is_refused_before_fleet_update(tmp_path, monkeypatch, capsys, dry_run):
    package = tmp_path / "s9-first-install.tar"
    package.write_bytes(bytes(1024))  # two end-of-archive blocks
    _patch_package(
        monkeypatch,
        _FakePackage(
            manifest=_FakeManifest(version="0.9.0", board_target="am1-s9", model="S9"),
            self_update_denied=True,
        ),
    )
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="192.0.2.21")])
    monkeypatch.setattr(
        ota, "_run_fleet_ota", lambda *args, **kwargs: pytest.fail("unexpected fleet execution")
    )

    args = _ns(output_format="json", package=str(package), dry_run=dry_run, yes=True)
    assert ota.run_update_fleet(args) == 2
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["expected_board_target"] == "am1-s9"
    assert row["signature_status"] == "signed"
    assert row["ota_state"] == ota.OTA_STATE_BLOCKED
    assert row["upload_state"] == ota.OTA_UPLOAD_NOT_STARTED
    assert "first_install_only" in row["detail"]


@pytest.mark.parametrize("output_format", ["json", "csv"])
def test_local_missing_package_returns_a_structured_failure(
    tmp_path, monkeypatch, capsys, output_format
):
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="192.0.2.21")])
    args = _ns(output_format=output_format, package=str(tmp_path / "missing.tar"))

    assert ota.run_update_fleet(args) == 2
    output = capsys.readouterr().out
    if output_format == "json":
        row = json.loads(output)["results"][0]
    else:
        [row] = list(csv.DictReader(output.splitlines()))
    assert row["ota_state"] == ota.OTA_STATE_BLOCKED
    assert row["verification_plan"] == "local_package_validation"
    assert row["signature_status"] == "not_checked"
    assert "Package not found" in row["detail"]


@pytest.mark.parametrize("mixed", [False, True])
def test_release_folder_without_selector_lists_filename_board_choices(tmp_path, monkeypatch, capsys, mixed):
    (tmp_path / "DCENTOS_AML3_S21_beta20261002.tar").touch()
    if mixed:
        (tmp_path / "DCENTOS_AML3_S21Pro_beta20261002.tar").touch()
    (tmp_path / "DCENTOS_BB3_S19jPro_beta20261002.tar").touch()
    (tmp_path / "DCENTOS_AML3_S21XP_beta20261002.tar").mkdir()
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="192.0.2.21")])
    monkeypatch.setattr(
        ota, "_run_fleet_ota", lambda *args, **kwargs: pytest.fail("unexpected fleet execution")
    )

    args = _ns(output_format="json", package=str(tmp_path), dry_run=False, yes=True)
    assert ota.run_update_fleet(args) == 2
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["ota_state"] == ota.OTA_STATE_BLOCKED
    assert row["upload_state"] == ota.OTA_UPLOAD_NOT_STARTED
    assert row["signature_status"] == "not_checked"
    assert "--release-board-target BOARD" in row["detail"]
    boards = "am3-s21, am3-s21pro" if mixed else "am3-s21"
    assert f"The archive filenames suggest {boards}." in row["detail"]
    assert ".tar.sig" in row["detail"]


def test_release_folder_duplicate_selection_names_the_exact_archives(tmp_path, monkeypatch, capsys):
    archives = ("DCENTOS_AML3_S21_beta20261002.tar", "DCENTOS_AML3_S21_stable20261119.tar")
    for name in (*reversed(archives), "DCENTOS_AML3_S21Pro_beta20261002.tar"):
        (tmp_path / name).touch()
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="192.0.2.21")])

    args = _ns(output_format="json", package=str(tmp_path), release_board_target="am3-s21", dry_run=True)
    assert ota.run_update_fleet(args) == 2
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["ota_state"] == ota.OTA_STATE_BLOCKED
    assert row["signature_status"] == "not_checked"
    assert ", ".join(archives) in row["detail"]
    assert "S21Pro" not in row["detail"]


def test_fleet_result_rows_carry_rail_and_honest_verification_plan():
    async def _execute(miner, plan, package, password=""):
        return _FakeResult(success=True, post_verify="rootfs window verified")

    results = _run_fleet(
        create_plan_fn=_plan_factory(method="amlogic_rootfs_window"),
        execute_install_fn=_execute,
    )
    rows = ota._fleet_update_rows(results)
    assert rows[0]["rail"] == "dcentos_fleet_rootfs_window"
    assert "amlogic_rootfs_window_write" in rows[0]["verification_plan"]
    assert "(operator reboot)" in rows[0]["verification_plan"]


# ----------------------------------------------------------------------
# Write-block carve-out: the guarded Amlogic rootfs-window route must not be
# vetoed by the S19-lane unstamped SKU heuristic (which refuses amlogic-s21
# because S21 is outside the *S19 first-install lane*, not because the unit
# is unidentified). Explicitly stamped blockers and customer_writable=false
# still refuse.
# ----------------------------------------------------------------------


def test_write_block_guarded_route_skips_unstamped_sku_heuristic():
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block

    miner = Miner(ip="10.0.0.21")
    miner.model = "Antminer S21"

    # Without the flag: the unstamped S21-class context resolves through the
    # S19-lane refusal and blocks (the gauntlet G22 behavior is preserved).
    assert first_install_write_block(
        None, capability=None, miner=miner, board_target="amlogic-s21"
    )

    # With the flag: the stricter route gates supersede the heuristic.
    assert (
        first_install_write_block(
            None,
            capability=None,
            miner=miner,
            board_target="amlogic-s21",
            guarded_amlogic_route=True,
        )
        is None
    )


def test_write_block_guarded_route_still_honors_stamped_blockers():
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block

    miner = Miner(ip="10.0.0.21")
    miner.model = "Antminer S21"
    stamped = {"status": "refused", "sku_class": "s21", "reason": "operator lane"}

    blocked = first_install_write_block(
        stamped,
        capability=None,
        miner=miner,
        board_target="amlogic-s21",
        guarded_amlogic_route=True,
    )
    assert blocked and "refuses" in blocked


def test_write_block_guarded_route_still_honors_customer_writable_false():
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block

    miner = Miner(ip="10.0.0.88")
    miner.model = "Antminer S19k Pro"

    blocked = first_install_write_block(
        None,
        capability={"customer_writable": False},
        miner=miner,
        board_target="amlogic-s19k",
        guarded_amlogic_route=True,
    )
    assert blocked == "capability.customer_writable=false refuses execution"


def test_plan_committed_guarded_amlogic_route_helper():
    from dcent_toolbox.core.installer import (
        InstallPlan,
        InstallMethod,
        _plan_committed_guarded_amlogic_route,
    )
    from dcent_toolbox.core.miner import FirmwareType

    miner = Miner(ip="192.0.2.21")
    miner.model = "Antminer S21"
    miner.firmware = FirmwareType.STOCK_BITMAIN
    committed = InstallPlan(
        miner=miner,
        method=InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-s21",
        artifact_state="restore_verified",
        route_id="amlogic-s21-stock-rootfs_window_lab",
    )
    assert _plan_committed_guarded_amlogic_route(committed) is True

    no_artifact = _FakePlan(method="amlogic_rootfs_window")
    no_artifact.artifact_state = ""
    assert _plan_committed_guarded_amlogic_route(no_artifact) is False

    other = _FakePlan(method="target_sysupgrade")
    other.artifact_state = "restore_verified"
    assert _plan_committed_guarded_amlogic_route(other) is False

    unstamped = _FakePlan(method="")
    unstamped.artifact_state = ""
    assert _plan_committed_guarded_amlogic_route(unstamped) is False
