"""NodeSSHSession — legacy-dropbear install-transport fallback.

The load-bearing property under test is EXIT-CODE FIDELITY: the install
executor aborts the destructive NAND sequence on a non-zero
`exec_command` exit code, but the underlying Node helper
(`transport.ssh._node_ssh_exec`) returns stdout-or-None and never the
remote `$?`. NodeSSHSession reconstructs the real exit code via a
sentinel and treats transport-failure / missing-sentinel as a HARD
error (never silently rc=0). These tests pin exactly that.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from dcent_toolbox.transport.ssh_session import NodeSSHSession, _RC_MARKER


def _run(coro):
    # Fresh event loop per call — get_event_loop() returns a stale/closed
    # loop once other suites have run (cross-test contamination).
    return asyncio.run(coro)


def _fake_node(return_value):
    """Patch _node_ssh_exec to return a fixed value (str or None)."""
    async def _stub(ip, user, password, cmd, timeout):
        # Echo back the wrapped sentinel behaviour the real remote would
        # produce, when return_value is a callable taking the wrapped cmd.
        if callable(return_value):
            return return_value(cmd)
        return return_value
    return patch("dcent_toolbox.transport.ssh._node_ssh_exec", _stub)


def test_exec_command_rc_zero_strips_sentinel():
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True

    def remote(wrapped: str) -> str:
        # The real remote runs `cmd\n__rc=$?; echo; echo __MARKER__$?`
        return f"hello world\n\n{_RC_MARKER}0\n"

    with _fake_node(remote):
        rc, out = _run(sess.exec_command("echo hello world"))
    assert rc == 0
    assert out == "hello world"
    assert _RC_MARKER not in out


def test_exec_command_nonzero_rc_is_propagated():
    """SAFETY-CRITICAL: a failed remote step must surface rc != 0 so the
    install executor aborts the destructive sequence."""
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True

    def remote(wrapped: str) -> str:
        return f"nandwrite: write error\n\n{_RC_MARKER}1\n"

    with _fake_node(remote):
        rc, out = _run(sess.exec_command("nandwrite /dev/mtd7 x"))
    assert rc == 1
    assert "nandwrite: write error" in out


def test_transport_failure_raises_not_rc0():
    """SAFETY-CRITICAL: Node transport failure (None) must RAISE, never be
    mistaken for a successful (rc=0) command."""
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True
    with _fake_node(None):
        with pytest.raises(RuntimeError, match="transport failed"):
            _run(sess.exec_command("flash_erase /dev/mtd7 0 0"))


def test_missing_sentinel_raises_not_rc0():
    """SAFETY-CRITICAL: a response without the sentinel must RAISE, never
    be assumed rc=0 (the path may gate a destructive write)."""
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True
    with _fake_node("partial output, connection dropped mid-stream"):
        with pytest.raises(RuntimeError, match="sentinel missing"):
            _run(sess.exec_command("dd if=x of=/dev/mtd7"))


def test_unparseable_sentinel_raises():
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True
    with _fake_node(f"out\n\n{_RC_MARKER}notanumber\n"):
        with pytest.raises(RuntimeError, match="unparseable"):
            _run(sess.exec_command("x"))


def test_connect_probe_success_then_failure():
    sess = NodeSSHSession("1.2.3.4")
    with _fake_node(f"__DCENT_NODE_PROBE__\n\n{_RC_MARKER}0\n"):
        _run(sess.connect())
    assert sess.is_connected is True
    sess.close()
    assert sess.is_connected is False

    sess2 = NodeSSHSession("1.2.3.4")
    with _fake_node(None):
        with pytest.raises(RuntimeError):
            _run(sess2.connect())
    assert sess2.is_connected is False


def test_exec_requires_connected():
    sess = NodeSSHSession("1.2.3.4")  # not connected
    with pytest.raises(RuntimeError, match="not connected"):
        _run(sess.exec_command("echo hi"))


def test_exec_streaming_invokes_on_line_and_returns_rc():
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True
    lines: list[str] = []

    def remote(wrapped: str) -> str:
        return f"l1\nl2\nl3\n\n{_RC_MARKER}0\n"

    with _fake_node(remote):
        rc, out = _run(
            sess.exec_streaming("multi", on_line=lines.append)
        )
    assert rc == 0
    assert lines == ["l1", "l2", "l3"]
    assert out == "l1\nl2\nl3"


def test_exec_streaming_nonzero_rc_still_propagates():
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True
    with _fake_node(f"stage1: aborting\n\n{_RC_MARKER}2\n"):
        rc, out = _run(sess.exec_streaming("/tmp/stage1.sh"))
    assert rc == 2
    assert "stage1: aborting" in out


def test_try_ssh_connect_falls_back_to_node_only_when_paramiko_fails():
    """`_try_ssh_connect` returns a NodeSSHSession ONLY after every
    paramiko attempt failed — and never when paramiko succeeds (zero
    behavior change for paramiko-capable targets)."""
    from dcent_toolbox.core import installer

    # Case A: paramiko works → must return the paramiko SSHSession, never Node.
    class _OkParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self): return None

    with patch.object(installer, "SSHSession", _OkParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession"
        ) as node_cls:
            sess = _run(installer._try_ssh_connect("9.9.9.9", "pw"))
        assert isinstance(sess, _OkParamiko)
        node_cls.assert_not_called()  # Node path untouched when paramiko OK

    # Case B: every paramiko cred fails → Node fallback is tried + returned.
    class _FailParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise OSError("Error reading SSH protocol banner")

    class _OkNode:
        def __init__(self, *a, **k): ...
        async def connect(self): return None

    with patch.object(installer, "SSHSession", _FailParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession", _OkNode
        ):
            sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))
        assert isinstance(sess, _OkNode)


def test_try_ssh_connect_node_fallback_reached_when_paramiko_absent():
    """If paramiko is entirely unavailable (RuntimeError 'paramiko is
    required'), the Node fallback is still reached (it needs no paramiko)."""
    from dcent_toolbox.core import installer

    class _NoParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise RuntimeError("paramiko is required for SSHSession")

    class _OkNode:
        def __init__(self, *a, **k): ...
        async def connect(self): return None

    with patch.object(installer, "SSHSession", _NoParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession", _OkNode
        ):
            sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))
        assert isinstance(sess, _OkNode)


def test_find_node_tool_resolves_repo_root_helpers():
    """`ssh_cmd.js` + `sftp_put.js` must resolve so the Node SSH fallback is not a
    silent no-op. They are now vendored in the package (`dcent_toolbox/_tools/`),
    with a repo-root `tools/` fallback in a dev monorepo. Regression pin for the
    old fixed parent×4/×5 guess that missed them entirely."""
    from dcent_toolbox.transport.ssh import find_node_tool

    for name in ("ssh_cmd.js", "sftp_put.js"):
        p = find_node_tool(name)
        assert p is not None, f"{name} not resolved (Node fallback would no-op)"
        assert p.is_file()
        assert p.name == name
        assert p.parent.name in ("_tools", "tools")


def test_find_node_tool_env_override(tmp_path, monkeypatch):
    from dcent_toolbox.transport.ssh import find_node_tool

    td = tmp_path / "tools"
    td.mkdir()
    (td / "ssh_cmd.js").write_text("// stub")
    monkeypatch.setenv("DCENT_TOOLS_DIR", str(td))
    assert find_node_tool("ssh_cmd.js") == td / "ssh_cmd.js"


def test_try_ssh_connect_returns_none_when_both_transports_fail():
    from dcent_toolbox.core import installer

    class _FailParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise OSError("banner")

    class _FailNode:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise RuntimeError("node probe failed")

    with patch.object(installer, "SSHSession", _FailParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession", _FailNode
        ):
            sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))
        assert sess is None


def test_try_ssh_connect_host_key_mismatch_does_not_fall_back_to_node():
    from dcent_toolbox.core import installer
    from dcent_toolbox.transport.ssh import SSHHostKeyMismatchError

    class _BadHostKeyParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise SSHHostKeyMismatchError("changed host key")

    with patch.object(installer, "SSHSession", _BadHostKeyParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession"
        ) as node_cls:
            sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))

    assert sess is None
    node_cls.assert_not_called()


# ---------------------------------------------------------------------------
# Legacy-dropbear connection-storm hardening (2026-05-16)
#
# ROOT CAUSE pinned here: the ancient dropbear on XIL-class units
# (lab unit `dropbear_2020.81`, which paramiko fundamentally CANNOT
# authenticate) has a persistent connection/failed-auth throttle. A full
# 6-credential paramiko dead-end storm locks the server out so the Node
# fallback (the ONLY working transport for these units) then fails with
# pre-handshake resets. The fix caps the paramiko dead-end storm and
# adds a single settle+retry to the Node loop on the throttle signature.
# ---------------------------------------------------------------------------


def test_paramiko_dead_end_storm_is_capped_before_node_fallback():
    """When paramiko can never connect (ancient dropbear), the Phase-1
    credential storm must STOP after the cap so it doesn't poison the
    server's connection throttle ahead of the Node fallback."""
    from dcent_toolbox.core import installer

    attempts = {"paramiko": 0}

    class _CountingFailParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            attempts["paramiko"] += 1
            # Transport-class failure (NOT "paramiko is required") —
            # exactly what dropbear_2020.81 produces for every cred.
            raise OSError("Error reading SSH protocol banner")

    class _OkNode:
        def __init__(self, *a, **k): ...
        async def connect(self): return None

    with patch.object(installer, "SSHSession", _CountingFailParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession", _OkNode
        ):
            sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))
    assert isinstance(sess, _OkNode)
    # The cap (3) must bound the storm well below the full ~7-credential
    # list so the ancient dropbear's connection budget survives for Node.
    assert attempts["paramiko"] == installer._MAX_PARAMIKO_DEAD_END_ATTEMPTS
    assert attempts["paramiko"] <= 3


def test_paramiko_capable_target_succeeds_before_cap_zero_change():
    """A paramiko-capable target authenticates on an early hit-rate
    credential and NEVER reaches the dead-end cap → zero behavior change.
    (The working cred here is the 2nd one tried.)"""
    from dcent_toolbox.core import installer

    state = {"n": 0}

    class _SecondCredParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            state["n"] += 1
            if state["n"] < 2:
                raise Exception("wrong credential")
            return None  # 2nd credential works

    with patch.object(installer, "SSHSession", _SecondCredParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession"
        ) as node_cls:
            sess = _run(installer._try_ssh_connect("9.9.9.9", "pw"))
        assert isinstance(sess, _SecondCredParamiko)
        # Reached paramiko success before the cap; Node never constructed.
        assert state["n"] == 2
        node_cls.assert_not_called()


def test_paramiko_required_runtimeerror_still_short_circuits_to_node():
    """The 'paramiko is required' RuntimeError must still break Phase-1
    immediately (not consume the dead-end cap) and reach Node."""
    from dcent_toolbox.core import installer

    class _NoParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise RuntimeError("paramiko is required for SSHSession")

    class _OkNode:
        def __init__(self, *a, **k): ...
        async def connect(self): return None

    with patch.object(installer, "SSHSession", _NoParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession", _OkNode
        ):
            sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))
        assert isinstance(sess, _OkNode)


def test_non_paramiko_required_runtimeerror_still_propagates():
    """A RuntimeError that is NOT 'paramiko is required' must still
    propagate (preserve the original don't-swallow intent)."""
    from dcent_toolbox.core import installer

    class _RaisingParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise RuntimeError("unexpected fatal — must not be swallowed")

    with patch.object(installer, "SSHSession", _RaisingParamiko):
        with pytest.raises(RuntimeError, match="must not be swallowed"):
            _run(installer._try_ssh_connect("203.0.113.109", "root"))


def test_node_fallback_settles_and_retries_once_on_throttle_signature():
    """On the first pre-handshake throttle signature the Node loop must
    pause once and retry the SAME credential (instead of blasting the
    rest of the list, which only deepens an ancient-dropbear lockout)."""
    from dcent_toolbox.core import installer

    class _FailParamiko:
        def __init__(self, *a, **k): ...
        async def connect(self):
            raise OSError("Error reading SSH protocol banner")

    calls = {"node": 0}

    class _ThrottledThenOkNode:
        def __init__(self, *a, **k): ...
        async def connect(self):
            calls["node"] += 1
            if calls["node"] == 1:
                # First Node attempt: ancient dropbear refuses
                # pre-handshake (the throttle signature).
                raise RuntimeError(
                    "Node SSH transport failed for 203.0.113.109 "
                    "(no response — NOT treated as success)"
                )
            return None  # the settle+retry recovers

    sleeps: list[float] = []

    async def _fake_sleep(s):
        sleeps.append(s)

    with patch.object(installer, "SSHSession", _FailParamiko):
        with patch(
            "dcent_toolbox.transport.ssh_session.NodeSSHSession",
            _ThrottledThenOkNode,
        ):
            with patch.object(installer.asyncio, "sleep", _fake_sleep):
                sess = _run(installer._try_ssh_connect("203.0.113.109", "root"))
    assert isinstance(sess, _ThrottledThenOkNode)
    assert calls["node"] == 2  # one fail + one retry of the same cred
    assert sleeps == [installer._NODE_THROTTLE_SETTLE_S]


def test_pre_handshake_throttle_classifier():
    """The throttle classifier must recognise the ancient-dropbear
    pre-handshake refusal signatures and NOT ordinary auth rejections.

    It is advisory only (decides settle+retry) — it never converts a
    failure into success; the NodeSSHSession safety contract is
    unaffected (covered by the rc-fidelity tests above)."""
    from dcent_toolbox.core import installer

    cls = installer._looks_like_pre_handshake_throttle
    assert cls(RuntimeError("Connection lost before handshake"))
    assert cls(OSError("[WinError 10054] ... forcibly closed by the remote host"))
    assert cls(ConnectionResetError("Connection reset by peer"))
    assert cls(OSError("Error reading SSH protocol banner"))
    assert cls(RuntimeError(
        "Node SSH transport failed for 203.0.113.109 (no response ...)"
    ))
    # Ordinary auth rejection is NOT a throttle — keep cycling creds.
    assert not cls(Exception("Authentication failed."))
    assert not cls(Exception("Permission denied (password)."))


def test_node_safety_contract_unaffected_by_storm_hardening():
    """Regression guard: the storm-hardening changes live entirely in
    `_try_ssh_connect`; the NodeSSHSession exit-code-fidelity / raise-on-
    None contract that gates the destructive NAND sequence is unchanged
    (transport failure must STILL raise, never become rc=0)."""
    sess = NodeSSHSession("1.2.3.4")
    sess._connected = True
    with _fake_node(None):
        with pytest.raises(RuntimeError, match="transport failed"):
            _run(sess.exec_command("flash_erase /dev/mtd7 0 0"))
    with _fake_node("garbled, no sentinel"):
        with pytest.raises(RuntimeError, match="sentinel missing"):
            _run(sess.exec_command("nandwrite /dev/mtd7 x"))
