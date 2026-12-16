"""E2E/integration: a full DCENT_OS fleet OTA flow through the public CLI.

Drives the REAL public entrypoint ``cli.commands.ota.run_update_fleet`` end to
end (argparse namespace -> package load/validate -> seam fan-out ->
``_run_fleet_ota`` -> ``_print_fleet_ota_results`` -> emitted JSON) against
synthetic transport — NO live miner. The unit tests in ``tests/test_ota_rail.py``
drive ``_run_fleet_ota`` in isolation and the entrypoint only for the dry-run /
confirmation paths; this tier exercises the WHOLE executing entrypoint with
``--yes`` so the load -> plan -> execute -> observe -> render integration is
covered.

Two of the named scenarios are pinned here:
* (2) OTA update flow — ``expected_version_observed`` is reported ONLY when the
  post-flash telemetry matches the package manifest version/board/model. The
  observation step drives the REAL ``_observe_dcentos_telemetry`` over a
  recorded ``/api/system/info`` body (``transport.http.http_get_json`` mocked).
* (3) Rollback / failure — a failed ``execute_install`` reports fail closed
  (original slot active, ``rollback_state=not_flashed_original_slot_active``,
  ``success=False``) and is NEVER a false OTA success.

Plus a telemetry-mismatch case (must stay ``flash_verified``, NOT
``expected_version_observed``) and a planner-refusal case (blocked-before-write,
fail closed), both through the full entrypoint.
"""

from __future__ import annotations

import argparse
import io
import json
import tarfile

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core.miner import Miner

from tests.e2e.fixtures import dcentos_system_info


# ---------------------------------------------------------------------------
# Recorded-fixture doubles for the package + installer + telemetry seams
# ---------------------------------------------------------------------------


class _Manifest:
    def __init__(self, version: str, board_target: str, model: str) -> None:
        self.version = version
        self.board_target = board_target
        self.model = model
        self.device_model = model


class _Package:
    """Stand-in for ``core.install_package.InstallPackage`` (signed, valid)."""

    def __init__(self, manifest: _Manifest, *, signature_status: str = "signed") -> None:
        self.manifest = manifest
        self._signature_status = signature_status

    @property
    def signature_status(self) -> str:
        return self._signature_status

    def validate(self) -> list[str]:
        return []


class _Plan:
    """Stand-in for ``core.installer.InstallPlan`` (executable)."""

    def __init__(
        self,
        *,
        blocked: bool = False,
        outcome: str = "supported",
        method: str = "target_sysupgrade",
        blockers=None,
    ) -> None:
        self._blocked = blocked
        self.planner_outcome = outcome
        self.method = method
        self.blockers = blockers or []

    @property
    def is_blocked(self) -> bool:
        return self._blocked


class _InstallResult:
    """Stand-in for ``core.installer.InstallResult``."""

    def __init__(self, *, success: bool, post_verify: str = "", error: str = "", stage1_log: str = "") -> None:
        self.success = success
        self.post_verify = post_verify
        self.error = error
        self.stage1_log = stage1_log


def _patch_package(monkeypatch, package: _Package) -> None:
    import dcent_toolbox.core.install_package as ipkg

    monkeypatch.setattr(
        ipkg.InstallPackage, "load", staticmethod(lambda path: package)
    )


async def _recorded_ladder_present(miner) -> str:
    """These post-flash fixtures model targets with a working fallback ladder."""
    return ota.LADDER_POSTURE_PRESENT


def _write_valid_tar(path) -> None:
    """Write a minimal valid tar archive so real _artifact_ioc_preflight runs cleanly."""
    with tarfile.open(path, "w") as tf:
        data = b"recorded-sysupgrade-bytes"
        info = tarfile.TarInfo("sysupgrade-am2/README")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


def _fleet_args(pkg_path, **overrides) -> argparse.Namespace:
    ns = argparse.Namespace(
        output_format="json",
        package=str(pkg_path),
        artifact_dir="/artifacts/restore-verified",
        accept_am2_persistent_beta=True,
        am2_recovery_staged=True,
        accept_unsigned_package_lab_only=False,
        dry_run=False,
        yes=True,
        concurrency=2,
        password="root",
        _ladder_probe_fn=_recorded_ladder_present,
    )
    for k, v in overrides.items():
        setattr(ns, k, v)
    return ns


def _run_fleet_entrypoint(monkeypatch, capsys, args) -> list[dict]:
    """Run the full ``run_update_fleet`` entrypoint and parse the JSON results."""
    ota.run_update_fleet(args)
    payload = json.loads(capsys.readouterr().out)
    return payload["results"]


# ===========================================================================
# (2) expected_version_observed ONLY on telemetry match — full entrypoint,
#     real observe function over a recorded /api/system/info body.
# ===========================================================================


def test_fleet_ota_expected_version_observed_only_on_telemetry_match(
    tmp_path, monkeypatch, capsys
):
    pkg_file = tmp_path / "sysupgrade-am2-s19jpro-zynq.tar"
    _write_valid_tar(pkg_file)
    manifest = _Manifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="Antminer S19j Pro")
    _patch_package(monkeypatch, _Package(manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="203.0.113.25")])

    async def _create_plan(miner, package, **kwargs):
        return _Plan(outcome="supported")

    async def _execute(miner, plan, package, password=""):
        return _InstallResult(
            success=True,
            post_verify="Target sysupgrade dual-slot flash + V1-V14 cold-boot proof verified",
            stage1_log='{"match": true} [4/5] U-Boot env updated: firmware=1',
        )

    # Drive the REAL _observe_dcentos_telemetry by recording the HTTP body it
    # parses — telemetry that MATCHES the manifest.
    async def _recorded_http(url, timeout=5.0, headers=None):
        assert "203.0.113.25" in url and "/api/system/info" in url
        return dcentos_system_info(
            version="1.4.0", model="Antminer S19j Pro", board_target="am2-s19jpro-zynq"
        )

    monkeypatch.setattr("dcent_toolbox.transport.http.http_get_json", _recorded_http)

    args = _fleet_args(
        pkg_file,
        _create_plan_fn=_create_plan,
        _execute_install_fn=_execute,
        # observe_fn left unset -> the REAL _observe_dcentos_telemetry runs.
    )
    rows = _run_fleet_entrypoint(monkeypatch, capsys, args)

    assert len(rows) == 1
    row = rows[0]
    assert row["ota_state"] == ota.OTA_STATE_EXPECTED_VERSION_OBSERVED
    assert row["proof_ladder_state"] == "expected_version_observed"
    assert row["observed_version"] == "1.4.0"
    assert row["observed_board_target"] == "am2-s19jpro-zynq"
    assert row["flipped_slot"] == "1"
    assert row["proof_scope"] == "expected_version_board_model_after_ab_flash"
    assert row["success"] is True


def test_fleet_ota_telemetry_mismatch_stays_flash_verified(tmp_path, monkeypatch, capsys):
    """A successful flash whose telemetry DISAGREES with the manifest must NOT
    be promoted to expected_version_observed — honesty contract through the
    full entrypoint."""
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    _write_valid_tar(pkg_file)
    manifest = _Manifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="Antminer S19j Pro")
    _patch_package(monkeypatch, _Package(manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="203.0.113.25")])

    async def _create_plan(miner, package, **kwargs):
        return _Plan(outcome="supported")

    async def _execute(miner, plan, package, password=""):
        return _InstallResult(
            success=True,
            post_verify="A/B sysupgrade verified",
            stage1_log="[4/5] U-Boot env updated: firmware=2",
        )

    # Recorded telemetry reports an OLDER version -> mismatch.
    async def _recorded_http(url, timeout=5.0, headers=None):
        return dcentos_system_info(
            version="1.3.0", model="Antminer S19j Pro", board_target="am2-s19jpro-zynq"
        )

    monkeypatch.setattr("dcent_toolbox.transport.http.http_get_json", _recorded_http)

    args = _fleet_args(
        pkg_file,
        _create_plan_fn=_create_plan,
        _execute_install_fn=_execute,
    )
    rows = _run_fleet_entrypoint(monkeypatch, capsys, args)

    row = rows[0]
    assert row["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    assert row["proof_ladder_state"] != "expected_version_observed"
    assert row["flipped_slot"] == "2"
    # The flash itself is real; the version was simply not observed.
    assert row["success"] is True
    assert "NOT observed" in row["detail"]


def test_fleet_ota_unreadable_telemetry_stays_flash_verified(tmp_path, monkeypatch, capsys):
    """Telemetry that can't be read keeps the result at flash_verified — a
    real flash is never downgraded, and a version is never fabricated."""
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    _write_valid_tar(pkg_file)
    manifest = _Manifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="Antminer S19j Pro")
    _patch_package(monkeypatch, _Package(manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="203.0.113.25")])

    async def _create_plan(miner, package, **kwargs):
        return _Plan(outcome="supported")

    async def _execute(miner, plan, package, password=""):
        return _InstallResult(success=True, post_verify="A/B sysupgrade verified")

    async def _http_down(url, timeout=5.0, headers=None):
        # http_get_json returns None on a network error; the observer maps
        # that to {} (no telemetry).
        return None

    monkeypatch.setattr("dcent_toolbox.transport.http.http_get_json", _http_down)

    args = _fleet_args(
        pkg_file,
        _create_plan_fn=_create_plan,
        _execute_install_fn=_execute,
    )
    rows = _run_fleet_entrypoint(monkeypatch, capsys, args)

    row = rows[0]
    assert row["ota_state"] == ota.OTA_STATE_FLASH_VERIFIED
    assert row["success"] is True
    assert row["observed_version"] == ""


# ===========================================================================
# (3) Rollback / failure path — failed flash is fail-closed (original slot
#     active, no false success) through the full entrypoint.
# ===========================================================================


def test_fleet_ota_failed_flash_is_fail_closed_original_slot_active(
    tmp_path, monkeypatch, capsys
):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    _write_valid_tar(pkg_file)
    manifest = _Manifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="Antminer S19j Pro")
    _patch_package(monkeypatch, _Package(manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="203.0.113.25")])

    async def _create_plan(miner, package, **kwargs):
        return _Plan(outcome="supported")

    async def _execute_fail(miner, plan, package, password=""):
        # The fail-closed writer: V1-V14 proof failed, env NEVER flipped.
        return _InstallResult(
            success=False,
            error="Target sysupgrade V1-V14 verification failed. Do not promote this miner.",
        )

    # Telemetry must NEVER be consulted on a failed flash — poison it.
    async def _must_not_observe(url, timeout=5.0, headers=None):  # pragma: no cover
        raise AssertionError("telemetry observed after a FAILED flash")

    monkeypatch.setattr("dcent_toolbox.transport.http.http_get_json", _must_not_observe)

    args = _fleet_args(
        pkg_file,
        _create_plan_fn=_create_plan,
        _execute_install_fn=_execute_fail,
    )
    rows = _run_fleet_entrypoint(monkeypatch, capsys, args)

    row = rows[0]
    assert row["success"] is False
    assert row["ota_state"] == ota.OTA_STATE_FAILED
    assert row["proof_ladder_state"] == "failed"
    # Fail closed: env never flipped, the ORIGINAL slot is still booting.
    assert row["rollback_state"] == "not_flashed_original_slot_active"
    assert row["proof_scope"] == "flash_failed_original_slot_active"
    assert "original slot still active" in row["detail"]


def test_fleet_ota_blocked_plan_refuses_before_any_flash(tmp_path, monkeypatch, capsys):
    """A planner gate that fires BEFORE any write is reported fail-closed
    (no slot touched) and never reaches execute_install."""
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    _write_valid_tar(pkg_file)
    manifest = _Manifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="Antminer S19j Pro")
    _patch_package(monkeypatch, _Package(manifest))
    monkeypatch.setattr(ota, "get_targets", lambda args: [Miner(ip="203.0.113.25")])

    async def _create_blocked(miner, package, **kwargs):
        return _Plan(blocked=True, outcome="evidence-gap", blockers=["gate 8a: unsigned package"])

    async def _must_not_execute(miner, plan, package, password=""):  # pragma: no cover
        raise AssertionError("execute_install ran on a BLOCKED plan")

    args = _fleet_args(
        pkg_file,
        _create_plan_fn=_create_blocked,
        _execute_install_fn=_must_not_execute,
    )
    rows = _run_fleet_entrypoint(monkeypatch, capsys, args)

    row = rows[0]
    assert row["success"] is False
    assert row["ota_state"] == ota.OTA_STATE_BLOCKED
    assert row["proof_ladder_state"] == "failed"
    assert row["rollback_state"] == "not_flashed_original_slot_active"


# ===========================================================================
# Batch fan-out — mixed fleet outcomes survive the full entrypoint together.
# ===========================================================================


def test_fleet_ota_batch_mixed_outcomes(tmp_path, monkeypatch, capsys):
    pkg_file = tmp_path / "sysupgrade-am2.tar"
    _write_valid_tar(pkg_file)
    manifest = _Manifest(version="1.4.0", board_target="am2-s19jpro-zynq", model="Antminer S19j Pro")
    _patch_package(monkeypatch, _Package(manifest))
    good = Miner(ip="203.0.113.25")
    bad = Miner(ip="203.0.113.26")
    monkeypatch.setattr(ota, "get_targets", lambda args: [good, bad])

    async def _create_plan(miner, package, **kwargs):
        return _Plan(outcome="supported")

    async def _execute(miner, plan, package, password=""):
        if miner.ip == bad.ip:
            return _InstallResult(success=False, error="V1-V14 verification failed")
        return _InstallResult(
            success=True,
            post_verify="A/B sysupgrade verified",
            stage1_log="[4/5] U-Boot env updated: firmware=1",
        )

    async def _observe(url, timeout=5.0, headers=None):
        return dcentos_system_info(
            version="1.4.0", model="Antminer S19j Pro", board_target="am2-s19jpro-zynq"
        )

    monkeypatch.setattr("dcent_toolbox.transport.http.http_get_json", _observe)

    args = _fleet_args(
        pkg_file,
        _create_plan_fn=_create_plan,
        _execute_install_fn=_execute,
    )
    rows = _run_fleet_entrypoint(monkeypatch, capsys, args)

    by_ip = {r["ip"]: r for r in rows}
    assert by_ip["203.0.113.25"]["ota_state"] == ota.OTA_STATE_EXPECTED_VERSION_OBSERVED
    assert by_ip["203.0.113.25"]["success"] is True
    assert by_ip["203.0.113.26"]["ota_state"] == ota.OTA_STATE_FAILED
    assert by_ip["203.0.113.26"]["success"] is False
    assert by_ip["203.0.113.26"]["rollback_state"] == "not_flashed_original_slot_active"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
