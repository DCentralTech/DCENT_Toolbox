"""Unit tests for the BeagleBone root privilege-escalation module (P2-A).

ALL OFFLINE: no live miner, no real socket, no real SSH session. The
tcp/22322 listener connector and the SSH-readback are both injected fakes, so
nothing here ever opens a port. Tests assert the safety contract:

  * dry-run / plan-only contacts nothing (device_contact == "none");
  * --yes / confirm is required before any wire contact;
  * a verified uid=0 readback is the ONLY thing that yields root_obtained, with
    privesc_path set;
  * a silent/absent listener fails CLOSED (privesc_unavailable / unreachable),
    never an overclaimed success;
  * emitted commands carry no forbidden stock-daemon artifact names.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.bitmain_bb import bitmain_bb_access as bba
from dcent_toolbox.bitmain_bb.bitmain_bb_access import (
    BB_STOCK_UPDATE_PORT,
    BBPrivescResult,
    BBRootEscalator,
    PrivescOutcome,
    PROOF_PRIVESC_UNAVAILABLE,
    PROOF_ROOT_CONFIRMED,
    ROOT_PROOF_PATH,
    build_listener_record,
    build_proof_command,
    build_root_foothold_command,
    escalate_to_root,
    plan_dirtycow_fallback,
    plan_root_privesc,
)
from dcent_toolbox.bitmain_bb.common import contains_forbidden_stock_artifact
from dcent_toolbox.locked_install import (
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DRY_RUN_READY,
    PROOF_NOT_TARGET_CONTACTED,
)


# ---------------------------------------------------------------------------
# Fakes — never touch the wire
# ---------------------------------------------------------------------------


class FakeConnector:
    """Records every send_recv; can simulate root, a silent listener, or refusal."""

    def __init__(self, *, reachable: bool = True, root_on_send: bool = False):
        self.reachable = reachable
        self.root_on_send = root_on_send
        self.calls: list[tuple[str, int, bytes]] = []
        # The fake "filesystem" the SSH readback reads from.
        self.proof_file: str | None = None

    def send_recv(self, ip, port, payload, *, timeout):
        self.calls.append((ip, port, payload))
        if not self.reachable:
            raise ConnectionRefusedError("simulated refused")
        if self.root_on_send:
            # Decode the framed command; if it's the proof command, "run as root"
            # by materialising the proof file with uid 0. The proof command is:
            #   printf "%s:%s\n" <nonce> "$(id -u)" > <PATH>
            # The nonce is the bare token immediately after the printf format.
            body = payload[4:].rstrip(b"\x00").decode("utf-8", "replace")
            if str(ROOT_PROOF_PATH) in body and 'printf' in body:
                toks = body.split()
                # toks: ['printf', '"%s:%s\\n"', '<nonce>', '"$(id', '-u)"', '>', '<path>']
                try:
                    nonce = toks[toks.index('"%s:%s\\n"') + 1].strip("'\"")
                    self.proof_file = f"{nonce}:0\n"
                except (ValueError, IndexError):
                    pass
        return b""  # listener echoes nothing reliable

    def make_ssh_exec(self):
        """An SSH-exec fake that reads back this connector's proof file."""
        def _exec(cmd: str, *, timeout: float = 10.0):
            if "cat" in cmd and str(ROOT_PROOF_PATH) in cmd:
                return self.proof_file
            return ""
        return _exec


def _fixed_nonce(token="deadbeefcafef00d"):
    return lambda: token


# ---------------------------------------------------------------------------
# Command / payload construction (pure)
# ---------------------------------------------------------------------------


def test_build_proof_command_writes_nonce_and_uid_no_forbidden_artifact():
    cmd = build_proof_command("abc123de")
    assert "abc123de" in cmd
    assert "id -u" in cmd
    assert str(ROOT_PROOF_PATH) in cmd
    # The privesc command must NOT carry a stock-daemon binary name.
    assert not contains_forbidden_stock_artifact((cmd,))


def test_build_proof_command_rejects_bad_nonce():
    with pytest.raises(ValueError):
        build_proof_command("")
    with pytest.raises(ValueError):
        build_proof_command("has space")


def test_build_listener_record_is_length_prefixed_and_nul_terminated():
    rec = build_listener_record("id")
    # 4-byte LE length prefix + body + NUL
    assert rec[4:] == b"id\x00"
    assert int.from_bytes(rec[:4], "little") == 3


def test_foothold_command_unlocks_root_shell_no_forbidden_artifact():
    cmd = build_root_foothold_command()
    assert "/etc/passwd" in cmd
    assert "/bin/sh" in cmd
    assert not contains_forbidden_stock_artifact((cmd,))
    # with a pubkey it appends an authorized_keys entry
    withkey = build_root_foothold_command("ssh-ed25519 AAAAkey op@dcent")
    assert "authorized_keys" in withkey
    assert "ssh-ed25519 AAAAkey op@dcent" in withkey


# ---------------------------------------------------------------------------
# Planner — contacts nothing
# ---------------------------------------------------------------------------


def test_plan_defaults_to_confirmation_required_and_contacts_nothing():
    plan = plan_root_privesc("10.0.0.5")
    d = plan.to_dict()
    assert d["device_contact"] == "none"
    assert d["proof_ladder_state"] == PROOF_CONFIRMATION_REQUIRED
    assert d["confirmation_state"] == "required"
    assert d["port"] == BB_STOCK_UPDATE_PORT
    assert d["vector"] == f"unauth-rce-listener-{BB_STOCK_UPDATE_PORT}"
    # the /etc/passwd-editing step is marked destructive
    assert any(s["destructive"] for s in d["steps"])


def test_plan_confirm_flips_state_but_still_contacts_nothing():
    plan = plan_root_privesc("10.0.0.5", confirm=True)
    d = plan.to_dict()
    assert d["proof_ladder_state"] == PROOF_DRY_RUN_READY
    assert d["confirmation_state"] == "acknowledged_yes"
    assert d["device_contact"] == "none"


def test_dirtycow_fallback_plan_is_review_only_never_auto_fired():
    plan = plan_dirtycow_fallback("10.0.0.5")
    d = plan.to_dict()
    assert d["device_contact"] == "none"
    assert d["confirmation_state"] == "manual_review_required"
    assert any("wedge" in c.lower() for c in d["caveats"])


# ---------------------------------------------------------------------------
# Driver — gating
# ---------------------------------------------------------------------------


def test_escalate_without_confirm_is_plan_only_and_opens_nothing():
    conn = FakeConnector(reachable=True, root_on_send=True)
    res = escalate_to_root(
        "10.0.0.5", ssh_exec=conn.make_ssh_exec(), connector=conn, confirm=False
    )
    assert isinstance(res, BBPrivescResult)
    assert res.outcome is PrivescOutcome.CONFIRMATION_REQUIRED
    assert res.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED
    assert res.device_contact == "none"
    assert res.privesc_path is None
    # the gate fired BEFORE any wire contact
    assert conn.calls == []


# ---------------------------------------------------------------------------
# Driver — happy path: verified root
# ---------------------------------------------------------------------------


def test_escalate_obtains_root_when_listener_runs_command_as_root():
    conn = FakeConnector(reachable=True, root_on_send=True)
    res = escalate_to_root(
        "10.0.0.5",
        ssh_exec=conn.make_ssh_exec(),
        connector=conn,
        confirm=True,
        nonce_factory=_fixed_nonce(),
        mint_foothold=True,
    )
    assert res.outcome is PrivescOutcome.ROOT_OBTAINED
    assert res.root_obtained is True
    assert res.proof_ladder_state == PROOF_ROOT_CONFIRMED
    assert res.root_uid_observed == 0
    assert res.privesc_path == f"unauth-rce-listener-{BB_STOCK_UPDATE_PORT}"
    # at least two sends: the proof command + the foothold mint
    assert len(conn.calls) >= 2
    # all sends went to the 22322 listener
    assert all(port == BB_STOCK_UPDATE_PORT for _, port, _ in conn.calls)


def test_foothold_is_skipped_when_disabled_but_root_still_obtained():
    conn = FakeConnector(reachable=True, root_on_send=True)
    res = escalate_to_root(
        "10.0.0.5",
        ssh_exec=conn.make_ssh_exec(),
        connector=conn,
        confirm=True,
        nonce_factory=_fixed_nonce(),
        mint_foothold=False,
    )
    assert res.outcome is PrivescOutcome.ROOT_OBTAINED
    # only the proof command was sent (no foothold mint)
    assert len(conn.calls) == 1


# ---------------------------------------------------------------------------
# Driver — fail-closed paths (no overclaim)
# ---------------------------------------------------------------------------


def test_silent_listener_no_uid0_proof_is_privesc_unavailable_not_success():
    # listener accepts the connection but the command never produces a uid=0
    # readback (e.g. patched / sandboxed / not actually root).
    conn = FakeConnector(reachable=True, root_on_send=False)
    res = escalate_to_root(
        "10.0.0.5",
        ssh_exec=conn.make_ssh_exec(),
        connector=conn,
        confirm=True,
        nonce_factory=_fixed_nonce(),
    )
    assert res.outcome is PrivescOutcome.PRIVESC_UNAVAILABLE
    assert res.proof_ladder_state == PROOF_PRIVESC_UNAVAILABLE
    assert res.root_obtained is False
    assert res.privesc_path is None
    assert res.listener_reachable is True


def test_unreachable_listener_with_no_ssh_is_unreachable_outcome():
    conn = FakeConnector(reachable=False)
    res = escalate_to_root(
        "10.0.0.5", ssh_exec=None, connector=conn, confirm=True,
        nonce_factory=_fixed_nonce(),
    )
    assert res.outcome is PrivescOutcome.UNREACHABLE
    assert res.proof_ladder_state == PROOF_NOT_TARGET_CONTACTED
    assert res.root_obtained is False
    assert res.privesc_path is None
    assert res.listener_reachable is False


def test_listener_refused_but_ssh_present_is_unavailable_not_unreachable():
    # connection refused, but we DO have an SSH session — distinguishable from
    # fully-unreachable. No uid=0 proof => fail-closed unavailable.
    conn = FakeConnector(reachable=False)
    res = escalate_to_root(
        "10.0.0.5",
        ssh_exec=lambda cmd, *, timeout=10.0: "",  # SSH up, but no proof file
        connector=conn,
        confirm=True,
        nonce_factory=_fixed_nonce(),
    )
    assert res.outcome is PrivescOutcome.PRIVESC_UNAVAILABLE
    assert res.root_obtained is False


def test_stale_proof_with_wrong_nonce_is_not_accepted_as_root():
    # The proof file exists but carries a DIFFERENT nonce (stale from a prior
    # run) — must NOT be accepted as this attempt's success.
    conn = FakeConnector(reachable=True, root_on_send=False)
    conn.proof_file = "OLDNONCE0000:0\n"  # uid 0 but wrong nonce
    res = escalate_to_root(
        "10.0.0.5",
        ssh_exec=conn.make_ssh_exec(),
        connector=conn,
        confirm=True,
        nonce_factory=_fixed_nonce("freshnonce1234"),
    )
    assert res.outcome is PrivescOutcome.PRIVESC_UNAVAILABLE
    assert res.root_uid_observed is None


def test_non_root_uid_readback_is_not_success():
    # proof file reports uid=1000 (still the miner user) — escalation failed.
    conn = FakeConnector(reachable=True, root_on_send=False)
    nonce = "abcd1234efgh"
    conn.proof_file = f"{nonce}:1000\n"
    res = escalate_to_root(
        "10.0.0.5",
        ssh_exec=conn.make_ssh_exec(),
        connector=conn,
        confirm=True,
        nonce_factory=_fixed_nonce(nonce),
    )
    assert res.outcome is PrivescOutcome.PRIVESC_UNAVAILABLE
    assert res.root_uid_observed == 1000
    assert res.privesc_path is None


# ---------------------------------------------------------------------------
# Result envelope
# ---------------------------------------------------------------------------


def test_result_to_dict_shape_is_stable():
    conn = FakeConnector(reachable=True, root_on_send=True)
    res = escalate_to_root(
        "10.0.0.5", ssh_exec=conn.make_ssh_exec(), connector=conn, confirm=True,
        nonce_factory=_fixed_nonce(),
    )
    d = res.to_dict()
    for key in (
        "ip", "outcome", "proof_ladder_state", "confirmation_state",
        "device_contact", "privesc_path", "root_uid_observed",
        "listener_reachable", "notes",
    ):
        assert key in d
    assert d["outcome"] == "root_obtained"
    assert d["privesc_path"] == f"unauth-rce-listener-{BB_STOCK_UPDATE_PORT}"


def test_class_and_function_entrypoints_agree():
    # BBRootEscalator and the escalate_to_root convenience wrapper are equivalent.
    conn1 = FakeConnector(reachable=True, root_on_send=True)
    direct = BBRootEscalator(
        "10.0.0.5", ssh_exec=conn1.make_ssh_exec(), connector=conn1,
        nonce_factory=_fixed_nonce(),
    ).escalate(confirm=True)
    conn2 = FakeConnector(reachable=True, root_on_send=True)
    wrapped = escalate_to_root(
        "10.0.0.5", ssh_exec=conn2.make_ssh_exec(), connector=conn2, confirm=True,
        nonce_factory=_fixed_nonce(),
    )
    assert direct.outcome is wrapped.outcome is PrivescOutcome.ROOT_OBTAINED
