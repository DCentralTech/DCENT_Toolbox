"""Warn + explicit acknowledge for maturity-tier installs (policy 2026-10-06).

Operator decision: people are never *prevented* from installing on hardware
they own because of a maturity label. A Lab preview / Developer preview
target is planned, shown a specific risk warning, and requires ONE explicit
acknowledgement: ``--accept-risk`` (non-interactive) or typing ``yes`` at the
prompt (interactive TTY). Without it the command stops with a message naming
the flag. Hardware-safety overrides and integrity gates are untouched.

No miner or network is contacted: detection, planning and execution are all
mocked.
"""

from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core import install_risk
from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.installer import InstallPlan, InstallResult
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.stage1_builder import InstallMethod

ROUTE = "amlogic-s19jpro-stock-rootfs_window_lab"


def _risk_plan(miner: Miner, *, accept_risk: bool) -> InstallPlan:
    """A planner-shaped am3-s19jpro-aml rootfs-window plan (Developer preview)."""
    warning = install_risk.warning_for_row(policy_for("am3-s19jpro-aml"), route_id=ROUTE)
    plan = InstallPlan(
        miner=miner,
        method=InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        source_firmware="stock",
        board_family="amlogic",
        board_target="amlogic-stock",
        route_id=ROUTE,
        artifact_state="restore_verified",
    )
    plan.identity.model = "Antminer S19j Pro"
    plan.available_capabilities = [
        "detect", "auth-ssh", "root-ssh", "backup", "restore-verified", "persistent-install",
    ]
    plan.accept_risk = accept_risk
    if accept_risk:
        plan.risk_warning = warning.acknowledge(install_risk.ACK_METHOD_FLAG)
        plan.planner_outcome = "supported"
    else:
        plan.risk_warning = warning
        plan.blockers.append(warning.blocker_text())
        plan.planner_outcome = "blocked"
    return plan


def _wire(monkeypatch):
    calls = {"plan_kwargs": [], "execute": []}

    async def _detect(miner, password=None):
        return miner

    async def _create_plan(miner, *args, **kwargs):
        calls["plan_kwargs"].append(kwargs)
        return _risk_plan(miner, accept_risk=bool(kwargs.get("accept_risk")))

    async def _execute(miner, plan, package, password="", on_progress=None, **kwargs):
        calls["execute"].append(miner.ip)
        return InstallResult(success=True, plan=plan, post_verify="write_verified_readback")

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "create_install_plan", _create_plan)
    monkeypatch.setattr(install_command, "execute_install", _execute)
    monkeypatch.setattr(install_command, "get_targets", lambda args: [Miner(ip="192.168.1.60")])
    monkeypatch.setattr(install_command, "_display_plan", lambda *a, **k: None)
    return calls


def _args(**overrides):
    ns = argparse.Namespace(
        firmware=None,
        runtime_binary=None,
        runtime_only=False,
        runtime_config=None,
        artifact_dir=None,
        source="auto",
        dry_run=False,
        resume=False,
        yes=True,
        output_format="json",
        list_routes=False,
        route=None,
        explain_only=False,
        accept_am2_persistent_beta=False,
        accept_vnish_aml_rootfs_window=False,
        accept_degraded_hardware=False,
        accept_retired_target=False,
        accept_risk=False,
        i_have_recovery=False,
        confirm_non_fan_install=True,
        install_concurrency=1,
        braiins_package=None,
        circuit_profile=None,
        circuit_volts=None,
        circuit_amps=None,
        circuit_derate=None,
        audit_live=False,
        password=None,
    )
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


def _json_out(capsys) -> dict:
    out = capsys.readouterr().out
    start = out.index("{")
    return json.loads(out[start:])


def _parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    install_command.register(sub)
    return parser


def test_register_exposes_accept_risk_flag():
    ns = _parser().parse_args(["install", "192.168.1.60", "-f", "x.tar", "--accept-risk"])
    assert ns.accept_risk is True
    assert _parser().parse_args(["install", "192.168.1.60", "-f", "x.tar"]).accept_risk is False


def test_ota_update_fleet_exposes_accept_risk_flag():
    from dcent_toolbox.cli.commands import ota

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    ota.register(sub)
    ns = parser.parse_args(
        ["ota", "update-fleet", "192.168.1.60", "-f", "x.tar", "--accept-risk"]
    )
    assert ns.accept_risk is True


def test_without_ack_json_stops_with_warning_and_flag(monkeypatch, capsys):
    calls = _wire(monkeypatch)
    install_command.run(_args())
    payload = _json_out(capsys)

    assert calls["execute"] == []
    assert calls["plan_kwargs"][0]["accept_risk"] is False
    assert payload["success"] is False
    codes = {error["code"] for error in payload["errors"]}
    assert "risk_acknowledgement_required" in codes
    risk_error = next(e for e in payload["errors"] if e["code"] == "risk_acknowledgement_required")
    assert risk_error["details"]["flag"] == "--accept-risk"
    assert risk_error["details"]["targets"] == ["192.168.1.60"]
    plan = payload["plans"][0]
    assert plan["risk_acknowledged"] is False
    assert plan["risk_warning"]["tier"] == "denied"
    assert plan["risk_warning"]["tier_label"].startswith("Developer preview")
    assert plan["risk_warning"]["acknowledgement_required"] is True
    assert plan["risk_warning"]["unproven"]
    assert plan["risk_warning"]["recovery"]
    assert any("--accept-risk" in blocker for blocker in plan["blockers"])


def test_accept_risk_flag_proceeds_to_execution(monkeypatch, capsys):
    calls = _wire(monkeypatch)
    install_command.run(_args(accept_risk=True))
    payload = _json_out(capsys)

    assert calls["plan_kwargs"][0]["accept_risk"] is True
    assert calls["execute"] == ["192.168.1.60"]
    assert payload["success"] is True
    plan = payload["plans"][0]
    assert plan["risk_acknowledged"] is True
    assert plan["risk_warning"]["acknowledgement_method"] == "flag"


def test_accept_risk_dry_run_is_ready_and_reports_ack(monkeypatch, capsys):
    calls = _wire(monkeypatch)
    install_command.run(_args(accept_risk=True, dry_run=True, yes=False))
    payload = _json_out(capsys)
    assert calls["execute"] == []
    assert payload["success"] is True
    assert payload["plans"][0]["risk_acknowledged"] is True


def test_accept_risk_implies_route_maturity_acks_but_not_safety_overrides(monkeypatch, capsys):
    calls = _wire(monkeypatch)
    install_command.run(_args(accept_risk=True))
    kwargs = calls["plan_kwargs"][0]
    assert kwargs["accept_am2_persistent_beta"] is True
    assert kwargs["accept_vnish_aml_rootfs_window"] is True
    # Physical-damage / corruption guards keep their own explicit overrides.
    assert kwargs["accept_degraded_hardware"] is False
    assert kwargs["accept_retired_target"] is False
    assert kwargs["am2_recovery_staged"] is False
    assert kwargs["accept_unsigned_package_lab_only"] is False


@pytest.mark.parametrize("answer,executed", [("yes", True), ("no", False)])
def test_interactive_prompt_acknowledges_or_stops(monkeypatch, capsys, answer, executed):
    calls = _wire(monkeypatch)
    monkeypatch.setattr(install_risk, "stdin_is_interactive", lambda: True)
    prompts = []

    def _input(self, prompt=""):
        prompts.append(prompt)
        return answer

    monkeypatch.setattr(install_command.Console, "input", _input)
    install_command.run(_args(output_format="table"))
    out = capsys.readouterr().out

    assert any("acknowledge" in prompt.lower() for prompt in prompts)
    assert (calls["execute"] == ["192.168.1.60"]) is executed
    assert "Developer preview" in out
    if not executed:
        assert "--accept-risk" in out


def test_json_output_never_prompts(monkeypatch, capsys):
    calls = _wire(monkeypatch)
    monkeypatch.setattr(install_risk, "stdin_is_interactive", lambda: True)

    def _input(self, prompt=""):  # pragma: no cover - must not be reached
        raise AssertionError("machine-readable output must not prompt")

    monkeypatch.setattr(install_command.Console, "input", _input)
    install_command.run(_args())
    assert calls["execute"] == []
    assert _json_out(capsys)["plans"][0]["risk_acknowledged"] is False


def test_warning_text_names_tier_unproven_risks_and_recovery():
    warning = install_risk.warning_for_row(policy_for("am2-s19pro"))
    assert warning.tier_label == "Lab preview"
    lines = "\n".join(warning.render_lines())
    assert "Lab preview" in lines
    assert "Not yet proven" in lines
    assert "What could go wrong" in lines
    assert "How to recover" in lines
    assert "--accept-risk" in lines
    assert not install_risk.warning_for_row(policy_for("am1-s9")).acknowledgement_required


def test_resolve_acknowledgement_non_interactive_without_flag_stays_pending():
    warning = install_risk.warning_for_row(policy_for("am3-s21"))
    unresolved = install_risk.resolve_acknowledgement(warning, accept_risk=False, interactive=False)
    assert unresolved.pending
    flagged = install_risk.resolve_acknowledgement(warning, accept_risk=True)
    assert flagged.acknowledged and flagged.acknowledgement_method == "flag"
    prompted = install_risk.resolve_acknowledgement(
        warning, accept_risk=False, interactive=True, prompt=lambda _p: "YES"
    )
    assert prompted.acknowledged and prompted.acknowledgement_method == "prompt"
    declined = install_risk.resolve_acknowledgement(
        warning, accept_risk=False, interactive=True, prompt=lambda _p: "y"
    )
    assert declined.pending
