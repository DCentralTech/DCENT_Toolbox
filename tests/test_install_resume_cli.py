"""W5 follow-up — `dcent install --resume` CLI wiring tests.

The idempotent re-drive engine (`core.installer.resume_install`) is fully
unit-tested in ``tests/test_install_resume.py``; this module pins ONLY the
thin CLI wiring added to ``cli/commands/install.py``:

  * ``register()`` adds a ``--resume`` store_true flag.
  * ``run()`` routes the per-target install op to ``resume_install``
    (NOT ``execute_install``) when ``--resume`` is set, and to
    ``execute_install`` otherwise.
  * ``--resume`` still honours the ``--yes`` gate (JSON without ``--yes``
    is ``confirmation_required`` and contacts neither function).

NO live miner is contacted: ``detect_firmware`` and ``create_install_plan``
are mocked to yield a supported plan, and both executor functions are
mocked to record which one ran without flashing anything.
"""

from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import InstallPlan, InstallResult
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.stage1_builder import InstallMethod


def _supported_plan(miner: Miner) -> InstallPlan:
    # An am1-s9 sysupgrade plan: supported + non-XIL, so the run() flow does
    # NOT trip the am2/XIL PSU-config (G5) or rail gates that would append a
    # blocker. The resume routing under test is method-agnostic.
    return InstallPlan(
        miner=miner,
        method=InstallMethod.SYSUPGRADE,
        source_firmware="dcentos",
        board_family="am1",
        board_target="am1-s9",
        planner_outcome="supported",
        route_id="dcentos-am1-s9-sysupgrade",
    )


def _wire_mocks(monkeypatch):
    """Mock detect + plan + both executors. Returns a calls dict."""
    calls = {"execute": [], "resume": []}

    async def _detect(miner, password=None):
        return miner

    async def _create_plan(miner, *args, **kwargs):
        return _supported_plan(miner)

    async def _execute(miner, plan, package, password="", on_progress=None, **kwargs):
        calls["execute"].append(miner.ip)
        return InstallResult(success=True, plan=plan, post_verify="executed-fresh")

    async def _resume(miner, plan, package, password="", on_progress=None, **kwargs):
        calls["resume"].append(miner.ip)
        return InstallResult(
            success=True,
            plan=plan,
            post_verify="resume_skip_completed_commit_env: verified",
        )

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "create_install_plan", _create_plan)
    monkeypatch.setattr(install_command, "execute_install", _execute)
    monkeypatch.setattr(install_command, "resume_install", _resume)
    monkeypatch.setattr(install_command, "get_targets", lambda args: [Miner(ip="192.168.1.50")])
    # Make plan display + circuit checks inert.
    monkeypatch.setattr(install_command, "_display_plan", lambda *a, **k: None)
    return calls


def _base_args(**overrides):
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
    for k, v in overrides.items():
        setattr(ns, k, v)
    return ns


# ---------------------------------------------------------------------------
# register()
# ---------------------------------------------------------------------------


def test_register_adds_resume_flag():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    install_command.register(sub)
    ns = parser.parse_args(["install", "192.168.1.50", "-f", "x.dcent", "--resume"])
    assert ns.resume is True
    # Default off.
    ns2 = parser.parse_args(["install", "192.168.1.50", "-f", "x.dcent"])
    assert ns2.resume is False


def test_register_adds_am2_persistent_beta_flag():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    install_command.register(sub)
    ns = parser.parse_args([
        "install",
        "192.168.1.109",
        "-f",
        "x.dcent",
        "--accept-am2-persistent-beta",
        "--i-have-recovery",
    ])
    assert ns.accept_am2_persistent_beta is True
    assert ns.i_have_recovery is True

    ns_alias = parser.parse_args([
        "install",
        "192.168.1.109",
        "-f",
        "x.dcent",
        "--beta-persistent",
        "--i-have-recovery",
    ])
    assert ns_alias.accept_am2_persistent_beta is True
    assert ns_alias.i_have_recovery is True


def test_register_accepts_am2_persistent_lab_flag(capsys):
    # The beta->lab rename makes `--accept-am2-persistent-lab` the PRIMARY
    # visible install flag (alias `--accept-am2-persistent-route`); it sets
    # the same `accept_am2_persistent_beta` runtime gate. The old
    # `--accept-am2-persistent-beta` / `--beta-persistent` spellings stay
    # as hidden (argparse.SUPPRESS) back-compat aliases — covered by
    # test_register_adds_am2_persistent_beta_flag above.
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    install_command.register(sub)
    ns = parser.parse_args([
        "install",
        "192.168.1.109",
        "-f",
        "x.dcent",
        "--accept-am2-persistent-lab",
        "--i-have-recovery",
    ])
    assert ns.accept_am2_persistent_beta is True
    assert ns.i_have_recovery is True

    with pytest.raises(SystemExit) as exc:
        parser.parse_args(["install", "--help"])
    assert exc.value.code == 0
    help_text = capsys.readouterr().out
    assert "--accept-am2-persistent-lab" in help_text
    assert "--guided-am2-persistent-lab" in help_text
    assert "--accept-am2-persistent-beta" not in help_text
    assert "--guided-am2-persistent-beta" not in help_text


# ---------------------------------------------------------------------------
# run() routing
# ---------------------------------------------------------------------------


def test_run_without_resume_calls_execute_install(monkeypatch, capsys):
    calls = _wire_mocks(monkeypatch)
    install_command.run(_base_args(resume=False))
    assert calls["execute"] == ["192.168.1.50"]
    assert calls["resume"] == []


def test_run_runtime_only_am2_skips_xil_persistent_gates(monkeypatch, capsys):
    calls = {"execute": []}

    async def _detect(miner, password=None):
        return miner

    async def _create_plan(miner, *args, **kwargs):
        return InstallPlan(
            miner=miner,
            method=None,
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            execution_mode="runtime_only",
            planner_outcome="runtime-only",
            route_id="braiinsos-am2-s19jpro-zynq-runtime",
        )

    async def _execute(miner, plan, package, password="", on_progress=None, **kwargs):
        calls["execute"].append(miner.ip)
        assert plan.blockers == []
        return InstallResult(success=True, plan=plan, post_verify="runtime-only")

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "create_install_plan", _create_plan)
    monkeypatch.setattr(install_command, "execute_install", _execute)
    monkeypatch.setattr(install_command, "get_targets", lambda args: [Miner(ip="192.168.1.109")])
    monkeypatch.setattr(install_command, "_display_plan", lambda *a, **k: None)

    install_command.run(_base_args(runtime_only=True))

    assert calls["execute"] == ["192.168.1.109"]


def test_run_am2_persistent_beta_sets_planner_accept(monkeypatch, capsys):
    seen: dict[str, bool] = {}

    async def _detect(miner, password=None):
        return miner

    async def _create_plan(miner, *args, **kwargs):
        seen["accept_am2_persistent_beta"] = kwargs.get("accept_am2_persistent_beta")
        seen["am2_recovery_staged"] = kwargs.get("am2_recovery_staged")
        return _supported_plan(miner)

    async def _execute(miner, plan, package, password="", on_progress=None, **kwargs):
        return InstallResult(success=True, plan=plan, post_verify="executed-fresh")

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "create_install_plan", _create_plan)
    monkeypatch.setattr(install_command, "execute_install", _execute)
    monkeypatch.setattr(install_command, "get_targets", lambda args: [Miner(ip="192.168.1.109")])
    monkeypatch.setattr(install_command, "_display_plan", lambda *a, **k: None)

    install_command.run(_base_args(
        accept_am2_persistent_beta=True,
        i_have_recovery=True,
    ))

    assert seen["accept_am2_persistent_beta"] is True
    assert seen["am2_recovery_staged"] is True


def test_run_with_resume_calls_resume_install(monkeypatch, capsys):
    calls = _wire_mocks(monkeypatch)
    install_command.run(_base_args(resume=True))
    assert calls["resume"] == ["192.168.1.50"]
    assert calls["execute"] == []
    # The resume decision rides through the result's post_verify into the
    # JSON envelope as the per-target message.
    out = capsys.readouterr().out
    assert "resume_skip_completed_commit_env" in out


def test_resume_still_honours_yes_gate(monkeypatch, capsys):
    """JSON without --yes must be confirmation_required and contact neither."""
    calls = _wire_mocks(monkeypatch)
    args = _base_args(resume=True)
    delattr(args, "yes")  # no --yes
    install_command.run(args)
    assert calls["execute"] == []
    assert calls["resume"] == []
    payload = json.loads(capsys.readouterr().out.strip())
    assert payload["state"] == "confirmation_required"


def test_resume_dry_run_does_not_contact_executor(monkeypatch, capsys):
    """--resume --dry-run plans only; it cannot know the on-target checkpoint
    without contacting the device, so it never calls resume_install."""
    calls = _wire_mocks(monkeypatch)
    install_command.run(_base_args(resume=True, dry_run=True))
    assert calls["execute"] == []
    assert calls["resume"] == []
