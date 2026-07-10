"""Tests for P2-C (2026-06-02) — BeagleBone root privesc wired into
`dcent install --auto-unlock`.

THE GAP this closes: P2-B (test_install_auto_unlock_stock.py) handled
SSH-CLOSED stock targets — for a Zynq it runs the web-bypass to ENABLE SSH;
for a non-Zynq it surfaced an honest manual next-step. But a stock BeagleBone
normally ships SSH ALREADY ON as the NON-ROOT miner:miner account, so it never
appeared in the closed-SSH set — yet a persistent NAND install needs ROOT.
P2-C drives the documented tcp/22322 unauth-RCE-as-root listener
(bitmain_bb_access.escalate_to_root) for SSH-OPEN stock BeagleBones BEFORE
GATHER_STATE:

  * already root             -> mark root-capable, target PROCEEDS to install.
  * non-root + privesc OK    -> root foothold minted, target PROCEEDS as root.
  * non-root + privesc fails -> target DROPPED with honest next-step
    (needs_root_privesc); install NEVER proceeds against a non-root unit.
  * SSH not reachable at all  -> DROPPED (needs_manual_uboot).

ALL tests are OFFLINE. Every transport (TCP port probe, the SSH session used
to read the uid=0 proof back, and the RawTcpConnector to the 22322 listener)
is mocked/injected — no live miner / socket / paramiko is touched. The privesc
contract is verified end-to-end: default dry-run, --yes gate, fail-closed drop,
proof-ladder vocabulary, no overclaim.
"""

from __future__ import annotations

import argparse
import asyncio
import json

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.bitmain_bb import bitmain_bb_access as bb_access
from dcent_toolbox.bitmain_bb.bitmain_bb_access import (
    BBPrivescResult,
    PrivescOutcome,
)
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _bb_stock(ip: str, *, model: str = "Antminer S19j Pro", board_family: str = "am3-bb") -> Miner:
    m = Miner(ip=ip)
    m.firmware = FirmwareType.STOCK_BITMAIN
    m.model = model
    if board_family:
        m.platform.board_family = board_family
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


class _FakeConnector:
    """Injectable RawTcpConnector — records sends, returns empty bytes."""

    def __init__(self):
        self.sends: list[tuple[str, int, bytes]] = []

    def send_recv(self, ip, port, payload, *, timeout):
        self.sends.append((ip, port, payload))
        return b""


def _ssh_returning(uid_map: dict[str, str]):
    """Build a fake async ssh_command that answers `id -u` per command text.

    `uid_map` maps a substring of the command to the stdout it returns; the
    root-proof readback (`cat /tmp/.dcent_root_proof`) is keyed by "cat".
    Returns None for unmatched commands (auth/transport failure).
    """
    async def _fake(ip, user, pwd, cmd, timeout=10.0):
        for needle, out in uid_map.items():
            if needle in cmd:
                return out
        return None

    return _fake


# ---------------------------------------------------------------------------
# 1. escalate_to_root is a clean importable entry returning a structured outcome
# ---------------------------------------------------------------------------

def test_escalate_to_root_importable_and_default_safe():
    # Importable directly; default confirm=False contacts nothing.
    res = bb_access.escalate_to_root("10.0.0.1")
    assert isinstance(res, BBPrivescResult)
    assert res.outcome is PrivescOutcome.CONFIRMATION_REQUIRED
    assert res.device_contact == "none"
    assert res.root_obtained is False
    # Structured outcome serializes cleanly.
    d = res.to_dict()
    assert d["outcome"] == "confirmation_required"
    assert d["privesc_path"] is None


def test_escalate_to_root_verified_uid0_is_root_obtained():
    conn = _FakeConnector()
    # The injected SSH reads back "<nonce>:0" for the proof file.
    captured = {}

    def _nonce():
        captured["nonce"] = "deadbeef"
        return "deadbeef"

    def _ssh_exec(cmd, *, timeout=10.0):
        if "cat" in cmd:
            return f"{captured['nonce']}:0\n"
        return ""

    res = bb_access.escalate_to_root(
        "10.0.0.2",
        ssh_exec=_ssh_exec,
        connector=conn,
        confirm=True,
        nonce_factory=_nonce,
    )
    assert res.root_obtained is True
    assert res.outcome is PrivescOutcome.ROOT_OBTAINED
    assert res.privesc_path == f"unauth-rce-listener-{bb_access.BB_STOCK_UPDATE_PORT}"
    # Proof-command send + foothold send both went through the connector.
    assert len(conn.sends) >= 2


def test_escalate_to_root_no_uid0_proof_is_privesc_unavailable():
    conn = _FakeConnector()

    def _ssh_exec(cmd, *, timeout=10.0):
        return ""  # listener silent, no proof marker

    res = bb_access.escalate_to_root(
        "10.0.0.3", ssh_exec=_ssh_exec, connector=conn, confirm=True,
    )
    assert res.root_obtained is False
    assert res.outcome is PrivescOutcome.PRIVESC_UNAVAILABLE


# ---------------------------------------------------------------------------
# 2. _bb_authenticated_uid — detect reachable session + uid (offline SSH)
# ---------------------------------------------------------------------------

def test_bb_authenticated_uid_nonroot_session():
    m = _bb_stock("10.0.0.10")
    uid, creds = asyncio.run(
        install_command._bb_authenticated_uid(
            m, "", _ssh_command=_ssh_returning({"id -u": "1000\n"}),
        )
    )
    assert uid == 1000
    assert creds == ("miner", "miner")  # stock default cred wins


def test_bb_authenticated_uid_root_session():
    m = _bb_stock("10.0.0.11")
    uid, _creds = asyncio.run(
        install_command._bb_authenticated_uid(
            m, "", _ssh_command=_ssh_returning({"id -u": "0\n"}),
        )
    )
    assert uid == 0


def test_bb_authenticated_uid_unreachable():
    m = _bb_stock("10.0.0.12")
    uid, creds = asyncio.run(
        install_command._bb_authenticated_uid(
            m, "", _ssh_command=_ssh_returning({}),  # nothing answers
        )
    )
    assert uid is None
    assert creds is None


# ---------------------------------------------------------------------------
# 3. _bb_run_root_privesc — the structured per-target outcome
# ---------------------------------------------------------------------------

def test_bb_run_root_privesc_already_root_proceeds():
    m = _bb_stock("10.0.0.20")
    outcome = asyncio.run(
        install_command._bb_run_root_privesc(
            m, "",
            _ssh_command=_ssh_returning({"id -u": "0\n"}),
        )
    )
    assert outcome["success"] is True
    assert outcome["root_capable"] is True
    assert outcome["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_ALREADY_ROOT


def test_bb_run_root_privesc_nonroot_privesc_succeeds():
    m = _bb_stock("10.0.0.21")

    def _fake_escalate(ip, *, ssh_exec, connector, confirm, mint_foothold):
        assert confirm is True  # never fires without confirm
        return BBPrivescResult(
            ip=ip,
            outcome=PrivescOutcome.ROOT_OBTAINED,
            proof_ladder_state=bb_access.PROOF_ROOT_CONFIRMED,
            confirmation_state="acknowledged_yes",
            device_contact="ssh+raw_tcp",
            privesc_path="unauth-rce-listener-22322",
            root_uid_observed=0,
        )

    outcome = asyncio.run(
        install_command._bb_run_root_privesc(
            m, "",
            _ssh_command=_ssh_returning({"id -u": "1000\n"}),
            _escalate=_fake_escalate,
        )
    )
    assert outcome["success"] is True
    assert outcome["root_capable"] is True
    assert outcome["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_ROOT_OBTAINED_VIA_PRIVESC
    # Creds re-pointed to root so the downstream install SSHes as root.
    assert m.credentials[0] == "root"


def test_bb_run_root_privesc_nonroot_privesc_fails_is_fail_closed():
    m = _bb_stock("10.0.0.22")

    def _fake_escalate(ip, *, ssh_exec, connector, confirm, mint_foothold):
        return BBPrivescResult(
            ip=ip,
            outcome=PrivescOutcome.PRIVESC_UNAVAILABLE,
            proof_ladder_state=bb_access.PROOF_PRIVESC_UNAVAILABLE,
            confirmation_state="acknowledged_yes",
            device_contact="ssh+raw_tcp",
        )

    outcome = asyncio.run(
        install_command._bb_run_root_privesc(
            m, "",
            _ssh_command=_ssh_returning({"id -u": "1000\n"}),
            _escalate=_fake_escalate,
        )
    )
    assert outcome["success"] is False
    assert outcome["root_capable"] is False
    assert outcome["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC
    assert outcome["next_action"]  # honest next-step present


def test_bb_run_root_privesc_no_session_is_needs_manual_uboot():
    m = _bb_stock("10.0.0.23")

    def _must_not_escalate(*a, **k):
        raise AssertionError("must not escalate without a reachable session")

    outcome = asyncio.run(
        install_command._bb_run_root_privesc(
            m, "",
            _ssh_command=_ssh_returning({}),  # SSH unreachable
            _escalate=_must_not_escalate,
        )
    )
    assert outcome["success"] is False
    assert outcome["root_capable"] is False
    assert outcome["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_NEEDS_MANUAL_UBOOT


# ---------------------------------------------------------------------------
# 4. Sub-phase dry-run — chained privesc -> install plan, NO privesc attempt
# ---------------------------------------------------------------------------

def test_bb_privesc_subphase_dry_run_emits_chained_plan(capsys):
    miners = [_bb_stock("10.0.0.30")]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=True,
        open_bb_stock=list(miners),
    )
    assert signal == "emitted"
    out = json.loads(capsys.readouterr().out.strip())
    assert out["mode"] == "auto-unlock-bb-root-privesc-plan"
    assert out["success"] is True
    assert out["state"] == "dry_run_ready"
    assert out["summary"]["requires_root_privesc"] is True
    plan = out["plans"][0]
    assert plan["ssh_enable_board_class"] == "beaglebone"
    assert plan["ssh_enable_state"] == install_command.SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC
    assert plan["privesc_port"] == bb_access.BB_STOCK_UPDATE_PORT
    steps = " ".join(plan["chained_steps"])
    assert "root" in steps
    assert "install" in steps
    # The target survives a dry-run (no execution, no drop).
    assert [m.ip for m in miners] == ["10.0.0.30"]


def test_bb_privesc_subphase_dry_run_makes_no_privesc_attempt(monkeypatch):
    def _boom(*a, **k):
        raise AssertionError("dry-run must not attempt the privesc")

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _boom
    )
    miners = [_bb_stock("10.0.0.31")]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=True,
        open_bb_stock=list(miners),
    )
    assert signal == "emitted"


# ---------------------------------------------------------------------------
# 5. Sub-phase --yes gate — execution refused without --yes
# ---------------------------------------------------------------------------

def test_bb_privesc_subphase_execute_without_yes_is_confirmation_required(monkeypatch, capsys):
    def _boom(*a, **k):
        raise AssertionError("privesc must NOT run without --yes")

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _boom
    )
    miners = [_bb_stock("10.0.0.40")]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=False),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=False,
        open_bb_stock=list(miners),
    )
    assert signal == "emitted"
    out = json.loads(capsys.readouterr().out.strip())
    assert out["success"] is False
    assert out["state"] == "confirmation_required"
    assert out["summary"]["confirmation_state"] == "required"
    # Target untouched (not dropped) on a confirmation-required gate.
    assert [m.ip for m in miners] == ["10.0.0.40"]


# ---------------------------------------------------------------------------
# 6. Sub-phase execute (--yes) — proceed / drop semantics
# ---------------------------------------------------------------------------

def test_bb_privesc_subphase_execute_nonroot_success_proceeds(monkeypatch):
    """BB non-root -> privesc succeeds -> proceeds + root marked."""
    def _fake_escalate(ip, *, ssh_exec, connector, confirm, mint_foothold):
        assert confirm is True
        return BBPrivescResult(
            ip=ip,
            outcome=PrivescOutcome.ROOT_OBTAINED,
            proof_ladder_state=bb_access.PROOF_ROOT_CONFIRMED,
            confirmation_state="acknowledged_yes",
            device_contact="ssh+raw_tcp",
            privesc_path="unauth-rce-listener-22322",
            root_uid_observed=0,
        )

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _fake_escalate
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({"id -u": "1000\n"})
    )

    bb = _bb_stock("10.0.0.50")
    miners = [bb]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
        open_bb_stock=[bb],
    )
    assert signal == "proceed_install"
    # Root-capable BB survives and SSHes as root downstream.
    assert [m.ip for m in miners] == ["10.0.0.50"]
    assert miners[0].credentials[0] == "root"


def test_bb_privesc_subphase_execute_privesc_fail_drops_target(monkeypatch):
    """BB privesc fails -> dropped + honest next-step + install never runs."""
    def _fake_escalate(ip, *, ssh_exec, connector, confirm, mint_foothold):
        return BBPrivescResult(
            ip=ip,
            outcome=PrivescOutcome.PRIVESC_UNAVAILABLE,
            proof_ladder_state=bb_access.PROOF_PRIVESC_UNAVAILABLE,
            confirmation_state="acknowledged_yes",
            device_contact="ssh+raw_tcp",
        )

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _fake_escalate
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({"id -u": "1000\n"})
    )

    bb = _bb_stock("10.0.0.51")
    miners = [bb]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
        open_bb_stock=[bb],
    )
    assert signal == "proceed_install"
    # Fail-closed: never proceed against a non-root unit.
    assert miners == []


def test_bb_privesc_subphase_execute_already_root_proceeds(monkeypatch):
    """BB already-root -> proceeds without firing the privesc."""
    def _must_not_escalate(*a, **k):
        raise AssertionError("already-root must not fire the privesc")

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _must_not_escalate
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({"id -u": "0\n"})
    )

    bb = _bb_stock("10.0.0.52")
    miners = [bb]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
        open_bb_stock=[bb],
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.52"]


def test_bb_privesc_subphase_execute_unreachable_drops_target(monkeypatch):
    """BB SSH unreachable -> dropped with needs_manual_uboot, no privesc."""
    def _must_not_escalate(*a, **k):
        raise AssertionError("must not escalate without a session")

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _must_not_escalate
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({})  # unreachable
    )

    bb = _bb_stock("10.0.0.53")
    miners = [bb]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
        open_bb_stock=[bb],
    )
    assert signal == "proceed_install"
    assert miners == []


# ---------------------------------------------------------------------------
# 7. Framing-mismatch / silent-listener privesc -> privesc_unavailable -> dropped
#    (drives the REAL escalator with an injected silent listener — no live I/O)
# ---------------------------------------------------------------------------

def test_bb_privesc_subphase_framing_mismatch_drops_target(monkeypatch):
    """A framing-mismatch / patched listener returns no uid=0 proof; the real
    escalator reports privesc_unavailable and the target is dropped."""
    conn = _FakeConnector()  # accepts the framed record but the listener is silent

    # Real escalator, injected silent connector + an SSH that never sees a
    # uid=0 proof (the listener didn't run our command -> framing mismatch).
    real_escalate = bb_access.escalate_to_root

    def _escalate_with_silent_listener(ip, *, ssh_exec, connector, confirm, mint_foothold):
        return real_escalate(
            ip,
            ssh_exec=lambda cmd, *, timeout=10.0: "",  # proof file never written
            connector=conn,
            confirm=confirm,
            mint_foothold=mint_foothold,
        )

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root",
        _escalate_with_silent_listener,
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({"id -u": "1000\n"})
    )

    bb = _bb_stock("10.0.0.60")
    miners = [bb]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=False,
        open_bb_stock=[bb],
    )
    assert signal == "proceed_install"
    # Framing mismatch -> privesc_unavailable -> dropped (fail-closed).
    assert miners == []


def test_bb_privesc_subphase_real_escalator_verified_root_proceeds(monkeypatch):
    """Drive the REAL escalator through the production _ssh_exec closure path
    (asyncio.to_thread + nested asyncio.run reading the uid=0 proof back over
    the injected async SSH transport). Verifies the nested-loop wiring works."""
    conn = _FakeConnector()
    captured = {"nonce": None}

    real_escalate = bb_access.escalate_to_root

    def _escalate_real_with_connector(ip, *, ssh_exec, connector, confirm, mint_foothold, **kw):
        # Use the production ssh_exec closure (NOT overridden); inject only the
        # silent TCP connector + a deterministic nonce so the proof matches.
        def _nonce():
            captured["nonce"] = "cafef00d"
            return "cafef00d"

        return real_escalate(
            ip,
            ssh_exec=ssh_exec,
            connector=conn,
            confirm=confirm,
            mint_foothold=mint_foothold,
            nonce_factory=_nonce,
        )

    async def _ssh(ip, user, pwd, cmd, timeout=10.0):
        if "id -u" in cmd:
            return "1000\n"
        if "cat" in cmd:
            # The (real) injected root command "wrote" <nonce>:0.
            return f"{captured['nonce']}:0\n"
        return ""

    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root",
        _escalate_real_with_connector,
    )
    monkeypatch.setattr(install_command, "ssh_command", _ssh)

    bb = _bb_stock("10.0.0.65")
    miners = [bb]
    signal = install_command._run_bb_root_privesc_subphase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
        open_bb_stock=[bb],
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.65"]
    assert miners[0].credentials[0] == "root"
    # The proof-command + foothold records were framed and sent to tcp/22322.
    assert any(port == bb_access.BB_STOCK_UPDATE_PORT for (_ip, port, _b) in conn.sends)


# ---------------------------------------------------------------------------
# 8. End-to-end through the SSH-enable phase — SSH-OPEN stock BB routes to the
#    BB privesc sub-phase (NOT the closed-SSH next-step), and Zynq logic intact.
# ---------------------------------------------------------------------------

def test_ssh_enable_phase_routes_open_bb_to_privesc_dry_run(monkeypatch, capsys):
    async def _open(ip, timeout=3.0):
        return True  # SSH OPEN

    monkeypatch.setattr(install_command, "_ssh_port_open", _open)

    miners = [_bb_stock("10.0.0.70")]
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
    assert out["mode"] == "auto-unlock-bb-root-privesc-plan"
    assert out["plans"][0]["ssh_enable_board_class"] == "beaglebone"


def test_ssh_enable_phase_open_zynq_still_skips(monkeypatch):
    """Open-SSH Zynq stock is NOT a BB → not routed to privesc, proceeds."""
    async def _open(ip, timeout=3.0):
        return True

    def _boom(*a, **k):
        raise AssertionError("Zynq must not enter the BB privesc sub-phase")

    monkeypatch.setattr(install_command, "_ssh_port_open", _open)
    monkeypatch.setattr(install_command, "_run_bb_root_privesc_subphase", _boom)

    zynq = Miner(ip="10.0.0.71")
    zynq.firmware = FirmwareType.STOCK_BITMAIN
    zynq.model = "Antminer S9"
    zynq.platform.board_family = "am1"
    miners = [zynq]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.71"]


def test_ssh_enable_phase_open_bb_privesc_fail_drops_and_blocks_install(monkeypatch):
    """SSH-open BB whose privesc fails is dropped before any install."""
    async def _open(ip, timeout=3.0):
        return True

    def _fake_escalate(ip, *, ssh_exec, connector, confirm, mint_foothold):
        return BBPrivescResult(
            ip=ip,
            outcome=PrivescOutcome.PRIVESC_UNAVAILABLE,
            proof_ladder_state=bb_access.PROOF_PRIVESC_UNAVAILABLE,
            confirmation_state="acknowledged_yes",
            device_contact="ssh+raw_tcp",
        )

    monkeypatch.setattr(install_command, "_ssh_port_open", _open)
    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _fake_escalate
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({"id -u": "1000\n"})
    )

    bb = _bb_stock("10.0.0.72")
    miners = [bb]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert miners == []  # dropped — install never proceeds against a non-root BB


def test_ssh_enable_phase_open_bb_already_root_survives(monkeypatch):
    async def _open(ip, timeout=3.0):
        return True

    def _must_not_escalate(*a, **k):
        raise AssertionError("already-root must not fire the privesc")

    monkeypatch.setattr(install_command, "_ssh_port_open", _open)
    monkeypatch.setattr(
        "dcent_toolbox.bitmain_bb.bitmain_bb_access.escalate_to_root", _must_not_escalate
    )
    monkeypatch.setattr(
        install_command, "ssh_command", _ssh_returning({"id -u": "0\n"})
    )

    bb = _bb_stock("10.0.0.73")
    miners = [bb]
    signal = install_command._run_auto_unlock_ssh_enable_phase(
        _ssh_enable_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.73"]


# ---------------------------------------------------------------------------
# 9. CLOSED-SSH BB still surfaces the honest next-step (review MEDIUM: the
#    "no privesc shipped" claim is now corrected, but closed-SSH still can't
#    run the session-bound privesc).
# ---------------------------------------------------------------------------

def test_closed_ssh_bb_next_step_no_longer_claims_no_privesc():
    step = install_command._ssh_enable_next_step_for_board("beaglebone", "10.0.0.80")
    assert step["state"] == install_command.SSH_ENABLE_STATE_NEEDS_MANUAL_UNLOCK
    # The corrected claim: privesc EXISTS (tcp/22322) but needs the existing
    # SSH session, so it can't run while port 22 is closed. It must NOT say the
    # toolbox has "no root privesc".
    blob = (step["detail"] + " " + step["operator_action"]).lower()
    assert "22322" in blob
    assert "no root privesc" not in blob
