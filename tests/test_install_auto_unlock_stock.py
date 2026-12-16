"""Tests for P2-B (2026-06-02) — `dcent install --auto-unlock` SSH-enable
orchestration for LOCKED STOCK Bitmain sources.

THE KEYSTONE: before P2-B, a stock Bitmain source with SSH closed classified
``install_direct`` and then hit installer.py's SSH-dependent GATHER_STATE
preflight, failing with a generic "run unlock first" blocker. P2-B makes
--auto-unlock dispatch the BOARD-APPROPRIATE SSH-enable BEFORE GATHER_STATE:

  * Zynq/XIL  → run the EXISTING unlock.py web-bypass cascade, verify SSH
    opened, then proceed into the install flow.
  * non-Zynq  → surface an HONEST manual/physical/evidence-gap next-step
    (no false success, no generic blocker).

ALL tests are OFFLINE. Every transport (port probe, web-bypass cascade,
firmware detection) is mocked/injected — no live miner / socket / paramiko /
httpx / pyserial is touched. These pin:

  * board classification from model/platform facts while SSH is closed;
  * the honest per-board non-Zynq next-step (state + operator action);
  * the reusable unlock.py `enable_ssh_via_web_bypass` cascade ordering +
    honest SSH-port verification;
  * the install orchestration: Zynq stock SSH-closed -> auto web-bypass ->
    proceeds; non-Zynq -> dropped with honest next-step; dry-run plan;
    --yes gate; SSH-already-open -> skip enable.
"""

from __future__ import annotations

import argparse
import asyncio
import json

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.cli.commands import unlock as unlock_command
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _stock(ip: str, *, model: str = "", board_family: str = "", board_target: str = "") -> Miner:
    m = Miner(ip=ip)
    m.firmware = FirmwareType.STOCK_BITMAIN
    m.model = model
    if board_family:
        m.platform.board_family = board_family
    if board_target:
        m.platform.board_target = board_target
    return m


def _ssh_enable_args(**overrides) -> argparse.Namespace:
    base = dict(
        firmware="rootfs.squashfs",
        password="",
        dry_run=True,
        auto_unlock=True,
        revert_to_stock=False,
        skip_confirm=False,
        revert_timeout=300,
        revert_poll_interval=0,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# 1. Board classification (SSH closed — model/platform facts only)
# ---------------------------------------------------------------------------

def test_classify_zynq_from_platform_board_family():
    board, ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.1", board_family="am2")
    )
    assert board == "zynq"
    assert "am2" in ev


def test_classify_zynq_from_s9_model():
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.2", model="Antminer S9")
    )
    assert board == "zynq"


def test_classify_zynq_from_s17_model():
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.3", model="Antminer S17 Pro")
    )
    assert board == "zynq"


def test_classify_zynq_from_s19_non_j_model():
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.4", model="Antminer S19 Pro")
    )
    assert board == "zynq"


def test_classify_beaglebone_from_platform():
    board, ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.5", board_family="am3-bb", board_target="am3-bb-s19jpro")
    )
    assert board == "beaglebone"
    assert "am3-bb" in ev


def test_classify_s19j_model_is_conservative_non_zynq():
    # S19j-class ships on BB18 OR Amlogic; neither has a web-bypass rail, so
    # the SSH-enable advice must NOT promise a Zynq web bypass.
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.6", model="Antminer S19j Pro")
    )
    assert board != "zynq"
    assert board in ("beaglebone", "amlogic")


def test_classify_amlogic_from_platform():
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.7", board_family="amlogic")
    )
    assert board == "amlogic"


def test_classify_amlogic_from_s21_model():
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.8", model="Antminer S21")
    )
    assert board == "amlogic"


def test_classify_cvitek_from_platform():
    board, _ev = install_command._classify_ssh_enable_board(
        _stock("10.0.0.9", board_family="cv1835")
    )
    assert board == "cvitek"


def test_classify_unknown_when_no_facts():
    board, _ev = install_command._classify_ssh_enable_board(_stock("10.0.0.10"))
    assert board == "unknown"


# ---------------------------------------------------------------------------
# 2. Honest per-board next-step — NEVER a false success
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "board_class,expected_state",
    [
        ("beaglebone", install_command.SSH_ENABLE_STATE_NEEDS_MANUAL_UNLOCK),
        ("amlogic", install_command.SSH_ENABLE_STATE_NEEDS_OTG_DOWNGRADE),
        ("cvitek", install_command.SSH_ENABLE_STATE_EVIDENCE_GAP),
        ("unknown", install_command.SSH_ENABLE_STATE_EVIDENCE_GAP),
    ],
)
def test_non_zynq_next_step_is_honest(board_class, expected_state):
    step = install_command._ssh_enable_next_step_for_board(board_class, "10.0.0.20")
    assert step["state"] == expected_state
    # Every non-Zynq next-step must carry an explicit operator action and must
    # NOT claim SSH was enabled.
    assert step["operator_action"]
    assert step["detail"]
    assert "enabled" not in step["state"]
    # The amlogic path must point at the OTG planner; the BB path at a manual
    # unlock; cvitek at a board swap / read-only.
    if board_class == "amlogic":
        assert "amlogic-unlock" in step["operator_action"]
        assert "--live-burn" in step["operator_action"]
        assert "planner-only" not in step["operator_action"].lower()
    if board_class == "beaglebone":
        assert "miner:miner" in step["detail"]


# ---------------------------------------------------------------------------
# 3. Reusable web-bypass cascade (unlock.py::enable_ssh_via_web_bypass)
# ---------------------------------------------------------------------------

def test_web_bypass_target_unreachable_when_port_80_closed():
    async def _check(ip, port):
        return False  # nothing reachable

    out = asyncio.run(
        unlock_command.enable_ssh_via_web_bypass(
            "10.0.0.30", "root", "auto", _check_port=_check,
        )
    )
    assert out["success"] is False
    assert out["unlock_state"] == unlock_command.UNLOCK_STATE_TARGET_UNREACHABLE


def test_web_bypass_ssh_pre_existing_uploads_no_payload():
    calls = {"pre_july": 0}

    async def _check(ip, port):
        return True  # both 80 and 22 open

    async def _pre_july(ip, pwd):
        calls["pre_july"] += 1
        return True

    out = asyncio.run(
        unlock_command.enable_ssh_via_web_bypass(
            "10.0.0.31", "root", "auto",
            _check_port=_check, _pre_july=_pre_july,
        )
    )
    assert out["success"] is True
    assert out["unlock_state"] == unlock_command.UNLOCK_STATE_SSH_PRE_EXISTING
    assert out["method_used"] == "pre_existing"
    # SSH already open -> the bypass cascade must not fire any method.
    assert calls["pre_july"] == 0


def test_web_bypass_pre_july_wins_and_verifies_ssh():
    state = {"port22": False}

    async def _check(ip, port):
        if port == 80:
            return True
        return state["port22"]

    async def _pre_july(ip, pwd):
        return True

    async def _enable_ssh(ip, pwd):
        # The enabler brings port 22 up.
        state["port22"] = True
        return True

    out = asyncio.run(
        unlock_command.enable_ssh_via_web_bypass(
            "10.0.0.32", "root", "auto",
            _check_port=_check, _pre_july=_pre_july, _enable_ssh=_enable_ssh,
        )
    )
    assert out["success"] is True
    assert out["unlock_state"] == unlock_command.UNLOCK_STATE_SSH_ENABLED_VIA_UNLOCK
    assert out["method_used"] == "pre-july"


def test_web_bypass_payload_accepted_but_ssh_never_opens_is_failure():
    """A bypass that uploads OK but never opens port 22 is NOT a success."""

    async def _check(ip, port):
        if port == 80:
            return True
        return False  # port 22 never comes up

    async def _pre_july(ip, pwd):
        return True  # bypass "accepted"

    async def _enable_ssh(ip, pwd):
        return False  # but the SSH enabler never confirms port 22

    async def _july(ip, pwd):
        return False

    async def _cfg(ip, username, password):
        return False, "no"

    async def _ping(ip, username, password):
        return False, "no"

    async def _host(ip, password):
        return False, "no"

    out = asyncio.run(
        unlock_command.enable_ssh_via_web_bypass(
            "10.0.0.33", "root", "auto",
            _check_port=_check, _pre_july=_pre_july, _enable_ssh=_enable_ssh,
            _july2019=_july, _config_restore=_cfg, _ping=_ping, _hostname=_host,
        )
    )
    assert out["success"] is False
    assert out["unlock_state"] == unlock_command.UNLOCK_STATE_FAILED
    assert out["proof_scope"] == unlock_command.PROOF_SCOPE_UNLOCK_FAILED_ALL_METHODS


# ---------------------------------------------------------------------------
# 4. SSH-enable phase — dry-run plan
# ---------------------------------------------------------------------------

def test_ssh_enable_dry_run_zynq_emits_chained_plan(monkeypatch, capsys):
    async def _closed(ip, timeout=3.0):
        return False  # SSH closed

    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)

    miners = [_stock("10.0.0.40", model="Antminer S9")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=True,
    )
    assert signal == "emitted"

    out = json.loads(capsys.readouterr().out.strip())
    assert out["success"] is True
    assert out["mode"] == "auto-unlock-ssh-enable-plan"
    assert out["state"] == "dry_run_ready"
    assert out["summary"]["requires_web_bypass"] is True
    plan = out["plans"][0]
    assert plan["ssh_enable_board_class"] == "zynq"
    assert plan["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_NEEDS_WEB_BYPASS
    # The chained plan names the web-bypass -> verify -> install sequence.
    steps = " ".join(plan["chained_steps"])
    assert "web-bypass" in steps
    assert "install" in steps


def test_ssh_enable_dry_run_amlogic_surfaces_otg_not_web_bypass(monkeypatch, capsys):
    async def _closed(ip, timeout=3.0):
        return False

    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)

    miners = [_stock("10.0.0.41", board_family="amlogic", model="Antminer S21")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=True,
    )
    assert signal == "emitted"

    out = json.loads(capsys.readouterr().out.strip())
    plan = out["plans"][0]
    assert plan["ssh_enable_board_class"] == "amlogic"
    assert plan["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_NEEDS_OTG_DOWNGRADE
    # Honest: not executable as a software ssh-enable.
    assert plan["proof_ladder_state"] == install_command.INSTALL_STATE_NOT_READY
    assert out["summary"]["requires_web_bypass"] is False


def test_ssh_enable_dry_run_ssh_open_skips(monkeypatch):
    async def _open(ip, timeout=3.0):
        return True  # SSH already open

    monkeypatch.setattr(install_command, "_ssh_port_open", _open)

    miners = [_stock("10.0.0.42", model="Antminer S9")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=True,
    )
    # SSH already open -> no plan emitted; normal install flow takes over.
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.42"]


# ---------------------------------------------------------------------------
# 5. SSH-enable phase — --yes gate
# ---------------------------------------------------------------------------

def test_ssh_enable_execute_without_yes_is_confirmation_required(monkeypatch, capsys):
    async def _closed(ip, timeout=3.0):
        return False

    def _no_bypass(*a, **k):
        raise AssertionError("web-bypass must NOT run without --yes")

    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.unlock.enable_ssh_via_web_bypass", _no_bypass
    )

    miners = [_stock("10.0.0.43", model="Antminer S9")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=False),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=False,
    )
    assert signal == "emitted"

    out = json.loads(capsys.readouterr().out.strip())
    assert out["success"] is False
    assert out["state"] == "confirmation_required"
    assert out["summary"]["confirmation_state"] == "required"


# ---------------------------------------------------------------------------
# 6. SSH-enable phase — execute (--yes)
# ---------------------------------------------------------------------------

def test_ssh_enable_execute_zynq_runs_bypass_and_proceeds(monkeypatch):
    """Zynq stock SSH-closed -> auto-runs web-bypass -> target survives."""
    calls = {"bypass": 0}

    async def _closed(ip, timeout=3.0):
        return False

    async def _bypass(ip, password, method):
        calls["bypass"] += 1
        return {
            "success": True,
            "unlock_state": unlock_command.UNLOCK_STATE_SSH_ENABLED_VIA_UNLOCK,
            "proof_scope": unlock_command.PROOF_SCOPE_SSH_OPENED_VIA_UNLOCK,
            "method_used": "pre-july",
            "detail": "ok",
        }

    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.unlock.enable_ssh_via_web_bypass", _bypass
    )

    miners = [_stock("10.0.0.44", model="Antminer S9")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert calls["bypass"] == 1
    # SSH-enabled Zynq target stays in the install list (and port 22 marked open).
    assert [m.ip for m in miners] == ["10.0.0.44"]
    assert 22 in miners[0].ports_open


def test_ssh_enable_execute_zynq_bypass_fail_drops_target(monkeypatch):
    async def _closed(ip, timeout=3.0):
        return False

    async def _bypass(ip, password, method):
        return {
            "success": False,
            "unlock_state": unlock_command.UNLOCK_STATE_FAILED,
            "proof_scope": unlock_command.PROOF_SCOPE_UNLOCK_FAILED_ALL_METHODS,
            "method_used": "",
            "detail": "all methods failed",
        }

    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.unlock.enable_ssh_via_web_bypass", _bypass
    )

    miners = [_stock("10.0.0.45", model="Antminer S9")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    # Bypass failed -> never proceed against a still-locked unit.
    assert miners == []


def test_ssh_enable_execute_non_zynq_dropped_with_honest_next_step(monkeypatch):
    """non-Zynq stock SSH-closed -> dropped (no false success), bypass never runs."""

    async def _closed(ip, timeout=3.0):
        return False

    def _no_bypass(*a, **k):
        raise AssertionError("non-Zynq target must not run the web-bypass cascade")

    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.unlock.enable_ssh_via_web_bypass", _no_bypass
    )

    miners = [_stock("10.0.0.46", board_family="amlogic", model="Antminer S21")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    # Amlogic has no software ssh-enable -> dropped, not falsely "installed".
    assert miners == []


def test_ssh_enable_execute_mixed_keeps_zynq_drops_amlogic(monkeypatch):
    async def _ssh_port(ip, timeout=3.0):
        # Both stock targets are SSH-closed.
        return False

    async def _bypass(ip, password, method):
        return {
            "success": True,
            "unlock_state": unlock_command.UNLOCK_STATE_SSH_ENABLED_VIA_UNLOCK,
            "proof_scope": unlock_command.PROOF_SCOPE_SSH_OPENED_VIA_UNLOCK,
            "method_used": "ping",
            "detail": "ok",
        }

    monkeypatch.setattr(install_command, "_ssh_port_open", _ssh_port)
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.unlock.enable_ssh_via_web_bypass", _bypass
    )

    zynq = _stock("10.0.0.47", model="Antminer S9")
    amlogic = _stock("10.0.0.48", board_family="amlogic", model="Antminer S21")
    miners = [zynq, amlogic]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    # Zynq (web-bypass succeeded) survives; Amlogic (no rail) is dropped.
    assert [m.ip for m in miners] == ["10.0.0.47"]


def test_ssh_enable_execute_ssh_already_open_skips(monkeypatch):
    """SSH already open on a stock target -> no enable, target survives."""

    async def _open(ip, timeout=3.0):
        return True

    def _no_bypass(*a, **k):
        raise AssertionError("must not run bypass when SSH already open")

    monkeypatch.setattr(install_command, "_ssh_port_open", _open)
    monkeypatch.setattr(
        "dcent_toolbox.cli.commands.unlock.enable_ssh_via_web_bypass", _no_bypass
    )

    miners = [_stock("10.0.0.49", model="Antminer S9")]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.49"]


def test_ssh_enable_no_stock_targets_proceeds(monkeypatch):
    """No stock targets in scope -> proceed unchanged, no port probe needed."""

    def _no_probe(*a, **k):
        raise AssertionError("no probe should run when there are no stock targets")

    monkeypatch.setattr(install_command, "_ssh_port_open", _no_probe)

    dcentos = Miner(ip="10.0.0.50")
    dcentos.firmware = FirmwareType.DCENTOS
    miners = [dcentos]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.50"]


# ---------------------------------------------------------------------------
# 7. End-to-end via run() — locked stock dry-run plan reaches the SSH-enable
#    phase (the revert phase defers when no custom-OS revert is needed)
# ---------------------------------------------------------------------------

def _full_run_args(ip: str, **overrides) -> argparse.Namespace:
    base = dict(
        targets=[ip],
        firmware="rootfs.squashfs",
        password="",
        dry_run=True,
        auto_unlock=True,
        revert_to_stock=False,
        skip_confirm=False,
        revert_timeout=300,
        revert_poll_interval=0,
        output_format="json",
        confirm_non_fan_install=False,
        accept_retired_target=False,
        accept_evidence_gap_target=False,
        acknowledge_evidence_gap=None,
        install_concurrency=1,
        runtime_only=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _admit_install_artifact(monkeypatch) -> None:
    """Keep these routing tests beyond the local package-authority gate."""
    monkeypatch.setattr(
        install_command,
        "_load_validated_install_package",
        lambda firmware_arg, console, fmt: (object(), False),
    )


def test_run_auto_unlock_dryrun_locked_stock_zynq_emits_ssh_enable_plan(monkeypatch, capsys, tmp_path):
    """Full run(): stock Zynq + SSH closed in --auto-unlock dry-run emits the
    chained ssh-enable -> install plan (the keystone path) rather than a
    generic blocker."""
    import tarfile

    fw = tmp_path / "fixture.tar"
    with tarfile.open(fw, "w"):
        pass

    async def _detect(m, password=None):
        m.firmware = FirmwareType.STOCK_BITMAIN
        m.model = "Antminer S9"
        return m

    async def _closed(ip, timeout=3.0):
        return False

    # Reuse the same detect for both the revert-phase detect_all and any later
    # detection. Local artifact validation succeeds before target resolution;
    # the SSH-enable phase then short-circuits in dry-run, so no install-plan
    # creation / GATHER_STATE runs.
    _admit_install_artifact(monkeypatch)
    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)
    # get_targets resolves the bare IP to a Miner.
    monkeypatch.setattr(
        install_command, "get_targets", lambda args: [Miner(ip=args.targets[0])]
    )
    # BitAxe autoroute probe must not contact anything.
    monkeypatch.setattr(
        install_command, "_maybe_dispatch_bitaxe_to_ota", lambda args, console: False
    )

    install_command.run(_full_run_args("10.0.0.60", firmware=str(fw)))
    out = json.loads(capsys.readouterr().out.strip())
    assert out["mode"] == "auto-unlock-ssh-enable-plan"
    assert out["success"] is True
    assert out["plans"][0]["ssh_enable_board_class"] == "zynq"


def test_run_auto_unlock_dryrun_locked_stock_amlogic_honest_next_step(monkeypatch, capsys, tmp_path):
    import tarfile

    fw = tmp_path / "fixture.tar"
    with tarfile.open(fw, "w"):
        pass

    async def _detect(m, password=None):
        m.firmware = FirmwareType.STOCK_BITMAIN
        m.model = "Antminer S21"
        m.platform.board_family = "amlogic"
        return m

    async def _closed(ip, timeout=3.0):
        return False

    _admit_install_artifact(monkeypatch)
    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_ssh_port_open", _closed)
    monkeypatch.setattr(
        install_command, "get_targets", lambda args: [Miner(ip=args.targets[0])]
    )
    monkeypatch.setattr(
        install_command, "_maybe_dispatch_bitaxe_to_ota", lambda args, console: False
    )

    install_command.run(_full_run_args("10.0.0.61", firmware=str(fw)))
    out = json.loads(capsys.readouterr().out.strip())
    assert out["mode"] == "auto-unlock-ssh-enable-plan"
    plan = out["plans"][0]
    assert plan["ssh_enable_board_class"] == "amlogic"
    assert plan["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_NEEDS_OTG_DOWNGRADE
    # Honest: no false "install ready" success for a locked Amlogic board.
    assert plan["proof_ladder_state"] == install_command.INSTALL_STATE_NOT_READY
