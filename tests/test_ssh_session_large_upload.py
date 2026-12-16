"""Paramiko-`SSHSession` large-upload integrity / fail-closed suite.

CONTEXT (reproduced live twice on lab unit, am2 S19j Pro, DCENT_OS,
`dropbear_2025.88`):

`dcent install 203.0.113.25 --runtime-only --runtime-binary <17MB dcentrald>`
progressed `[5%] staging → [20%] stopping daemons → [35%] Uploading
runtime binary (17324KB)` then died with `Socket exception: An existing
connection was forcibly closed by the remote host (10054)`. Identical on
retry — NOT transient.

ROOT CAUSE: lab unit's `dropbear_2025.88` is modern enough that **paramiko
CAN authenticate it**, so `_try_ssh_connect` returns a paramiko
`SSHSession` (NodeSSHSession is only reached when paramiko *fails*, e.g.
the older lab unit `dropbear_2020.81`). DCENT_OS dropbear ships with **NO
sftp-server** by design (`dcentos-common.fragment:61` "We accept no
SFTP"). So `SSHSession.upload_bytes` SFTP-attempt failed and fell to the
OLD base64-over-exec fallback: it base64-expanded the 17 MB binary ~33%
then drove it as ~480 sequential `echo -n '<48KB>' >> file.b64`
exec_command channels. Legacy dropbear forcibly closes the connection
(WinError 10054) partway through that hammering, AND the base64 path had
NO post-upload integrity check — a truncated decode could be reported as
success (catastrophic: this same path carries the eventual NAND-flash
payload).

THE FIX: `SSHSession.upload_bytes` / `upload_file` keep the SFTP fast
path for sftp-capable targets, but the no-sftp fallback now routes
through the PROVEN `tools/sftp_put.js` chunked-backpressure transport
(`_robust_upload_no_sftp` → `_node_sftp_put`) with a fail-closed remote
`wc -c` size verification. A short / truncated upload RAISES — it is
never reported as success.

These tests pin that contract for the paramiko `SSHSession` path that
lab unit actually uses (the `NodeSSHSession` path is pinned separately in
`test_sftp_put_large_file.py`).
"""

from __future__ import annotations

import asyncio
import inspect
from unittest.mock import patch

import pytest

from dcent_toolbox.transport.ssh_session import SSHSession


def _run(coro):
    return asyncio.run(coro)


# A 17 MB payload — the exact failing size class on lab unit (17324 KB).
_BIG = 17_739_776


class _FakeSftp:
    """Minimal paramiko SFTP stand-in that *fails* (no sftp-server)."""

    def open_sftp(self):  # pragma: no cover - exercised via SSHSession
        raise OSError("Channel closed (no sftp-server on this dropbear)")

    def get_transport(self):
        return self

    def is_active(self):
        return True

    def open_sftp_client(self):
        return self.open_sftp()


def _connected_session(remote_size_for):
    """An SSHSession wired so:

    * SFTP is unavailable (no sftp-server — the DCENT_OS reality);
    * `exec_command` answers `wc -c < <path>` with `remote_size_for(path)`
      and rc 0 for everything else.
    """
    sess = SSHSession("203.0.113.25", user="root", password="root")
    sess._client = _FakeSftp()  # is_connected uses transport; patched below

    async def _fake_exec(cmd, timeout=30.0):
        if cmd.startswith("wc -c < "):
            # remote_path is now shell-quoted (A2c-5): strip the wrapping
            # single quotes that _quote_remote_path adds.
            path = cmd.split("wc -c < ", 1)[1].split(" ", 1)[0].strip("'")
            return 0, str(remote_size_for(path))
        return 0, ""

    sess.exec_command = _fake_exec  # type: ignore[assignment]
    return sess


def _patch_is_connected(value=True):
    return patch.object(
        type(SSHSession("x")), "is_connected",
        property(lambda self: value),
    )


def _patch_node_put(result):
    """Patch _node_sftp_put. `result` is bool, or a callable(lp,rp)->bool."""

    async def _fake(ip, user, password, local_path, remote_path, timeout):
        if callable(result):
            return result(local_path, remote_path)
        return result

    return patch(
        "dcent_toolbox.transport.ssh_session._node_sftp_put", _fake
    )


# ---------------------------------------------------------------------------
# 1. The fragile base64-over-exec storm is GONE (regression pin for the
#    exact lab unit failure mechanism).
# ---------------------------------------------------------------------------


def test_no_base64_over_exec_storm_in_ssh_session():
    """`SSHSession` must no longer contain the base64-over-exec fallback
    that legacy `dropbear_2025.88` forcibly closed at ~35% of a 17 MB
    upload. The robust path is `_node_sftp_put` instead."""
    src = inspect.getsource(SSHSession)
    assert ">> {remote_path}.b64" not in src, (
        "the base64-over-exec storm (the lab unit 10054 root cause) must be "
        "removed from SSHSession's upload path"
    )
    assert "base64 -d" not in src, (
        "no base64-decode-on-target fallback should remain in SSHSession"
    )
    assert "_node_sftp_put" in src, (
        "SSHSession's no-sftp fallback must route through the proven "
        "sftp_put.js chunked-backpressure transport"
    )


# ---------------------------------------------------------------------------
# 2. upload_bytes / upload_file — no-sftp fallback succeeds ONLY on a
#    full, size-verified transfer.
# ---------------------------------------------------------------------------


def test_upload_bytes_no_sftp_full_transfer_succeeds():
    data = b"D" * _BIG
    sess = _connected_session(lambda path: _BIG)  # remote == local
    with _patch_is_connected(True), _patch_node_put(True):
        _run(sess.upload_bytes(data, "/tmp/dcentrald_runtime.new", mode=0o755))


def test_upload_file_no_sftp_full_transfer_succeeds(tmp_path):
    f = tmp_path / "dcentrald"
    f.write_bytes(b"E" * _BIG)
    sess = _connected_session(lambda path: _BIG)
    with _patch_is_connected(True), _patch_node_put(True):
        _run(sess.upload_file(str(f), "/tmp/dcentrald_runtime"))


# ---------------------------------------------------------------------------
# 3. SAFETY-CRITICAL: a truncated/short remote MUST fail closed (raise),
#    never be reported as a successful upload (it would later hit NAND).
# ---------------------------------------------------------------------------


def test_upload_bytes_truncated_remote_raises_fail_closed():
    """sftp_put.js (somehow) reports ok but the remote file is short —
    the independent Python size-verify MUST raise."""
    data = b"D" * _BIG
    short = _BIG - 5_034_000  # the ~19% truncation class
    sess = _connected_session(lambda path: short)
    with _patch_is_connected(True), _patch_node_put(True):
        with pytest.raises(RuntimeError, match="size mismatch"):
            _run(sess.upload_bytes(data, "/tmp/dcentrald_runtime.new"))


def test_upload_file_truncated_remote_raises_fail_closed(tmp_path):
    f = tmp_path / "dcentrald"
    f.write_bytes(b"E" * _BIG)
    sess = _connected_session(lambda path: 1)  # 1 byte landed
    with _patch_is_connected(True), _patch_node_put(True):
        with pytest.raises(RuntimeError, match="size mismatch"):
            _run(sess.upload_file(str(f), "/tmp/dcentrald_runtime"))


def test_upload_bytes_sftp_put_nonzero_raises_fail_closed():
    """When sftp_put.js itself exits non-zero (its post-fix truncation
    behaviour) `_node_sftp_put` -> False -> upload MUST raise."""
    data = b"D" * _BIG
    sess = _connected_session(lambda path: _BIG)
    with _patch_is_connected(True), _patch_node_put(False):
        with pytest.raises(RuntimeError, match="fail-closed|failed"):
            _run(sess.upload_bytes(data, "/tmp/dcentrald_runtime.new"))


def test_upload_file_sftp_put_nonzero_raises_fail_closed(tmp_path):
    f = tmp_path / "dcentrald"
    f.write_bytes(b"E" * 4096)
    sess = _connected_session(lambda path: 4096)
    with _patch_is_connected(True), _patch_node_put(False):
        with pytest.raises(RuntimeError, match="fail-closed|failed"):
            _run(sess.upload_file(str(f), "/tmp/dcentrald_runtime"))


def test_upload_bytes_remote_size_unreadable_raises_fail_closed():
    """If the remote size can't be read (`wc` rc!=0 / -1), that is NOT
    success — it must raise (fail closed)."""
    data = b"D" * 4096

    sess = SSHSession("203.0.113.25", user="root", password="root")
    sess._client = _FakeSftp()

    async def _fake_exec(cmd, timeout=30.0):
        if cmd.startswith("wc -c < "):
            return 1, "-1"  # wc failed
        return 0, ""

    sess.exec_command = _fake_exec  # type: ignore[assignment]
    with _patch_is_connected(True), _patch_node_put(True):
        with pytest.raises(RuntimeError, match="size mismatch"):
            _run(sess.upload_bytes(data, "/tmp/x"))


# ---------------------------------------------------------------------------
# 4. SFTP fast path (sftp-capable targets) still works — and now also
#    fails closed on a short SFTP write.
# ---------------------------------------------------------------------------


class _OkSftp:
    """A working paramiko SFTP that records what it wrote."""

    def __init__(self, store):
        self._store = store

    def open_sftp(self):
        return self

    def get_transport(self):
        return self

    def is_active(self):
        return True

    def open_sftp_client(self):
        return self.open_sftp()

    def file(self, path, mode):
        store = self._store

        class _F:
            def __enter__(self_):
                return self_

            def __exit__(self_, *a):
                return False

            def write(self_, b):
                store[path] = store.get(path, 0) + len(b)

        return _F()

    def put(self, local_path, remote_path):
        from pathlib import Path as _P

        self._store[remote_path] = _P(local_path).stat().st_size

    def chmod(self, path, mode):
        pass

    def close(self):
        pass


def test_sftp_fast_path_still_works_for_sftp_capable_target():
    store: dict[str, int] = {}
    data = b"S" * (3 * 1024 * 1024)
    sess = SSHSession("203.0.113.99", user="root", password="root")
    sess._client = _OkSftp(store)

    async def _fake_exec(cmd, timeout=30.0):
        if cmd.startswith("wc -c < "):
            # remote_path is now shell-quoted (A2c-5): strip the wrapping
            # single quotes that _quote_remote_path adds.
            path = cmd.split("wc -c < ", 1)[1].split(" ", 1)[0].strip("'")
            return 0, str(store.get(path, -1))
        return 0, ""

    sess.exec_command = _fake_exec  # type: ignore[assignment]

    # If SFTP works, _node_sftp_put must NEVER be called (fast path wins).
    async def _must_not_call(*a, **k):
        raise AssertionError("Node fallback used despite working SFTP")

    with _patch_is_connected(True), patch(
        "dcent_toolbox.transport.ssh_session._node_sftp_put", _must_not_call
    ):
        _run(sess.upload_bytes(data, "/tmp/sftp_target"))
    assert store["/tmp/sftp_target"] == len(data)


def test_sftp_fast_path_short_write_fails_closed():
    """A short SFTP write must ALSO fail closed (never trust a flash-bound
    payload without a size check, even on the SFTP path)."""
    store: dict[str, int] = {}
    data = b"S" * (2 * 1024 * 1024)
    sess = SSHSession("203.0.113.99", user="root", password="root")

    class _ShortSftp(_OkSftp):
        def file(self, path, mode):
            store = self._store

            class _F:
                def __enter__(self_):
                    return self_

                def __exit__(self_, *a):
                    return False

                def write(self_, b):
                    # Only half the bytes land (a short SFTP write).
                    store[path] = len(b) // 2

            return _F()

    sess._client = _ShortSftp(store)

    async def _fake_exec(cmd, timeout=30.0):
        if cmd.startswith("wc -c < "):
            # remote_path is now shell-quoted (A2c-5): strip the wrapping
            # single quotes that _quote_remote_path adds.
            path = cmd.split("wc -c < ", 1)[1].split(" ", 1)[0].strip("'")
            return 0, str(store.get(path, -1))
        return 0, ""

    sess.exec_command = _fake_exec  # type: ignore[assignment]

    # SFTP "succeeds" but writes short → the size-verify must catch it.
    # _node_sftp_put would then be tried (SFTP path raised); make it also
    # land short so the whole upload fails closed.
    with _patch_is_connected(True), _patch_node_put(
        lambda lp, rp: store.__setitem__(rp, 1) or True
    ):
        with pytest.raises(RuntimeError, match="size mismatch"):
            _run(sess.upload_bytes(data, "/tmp/short_target"))


# ---------------------------------------------------------------------------
# 5. Windows / Git-bash hardening: the Node subprocess env disables MSYS
#    path-conversion so a *remote* POSIX path is passed through verbatim.
# ---------------------------------------------------------------------------


def test_node_subprocess_env_disables_msys_pathconv():
    from dcent_toolbox.transport.ssh_session import _node_subprocess_env

    env = _node_subprocess_env()
    assert env["MSYS_NO_PATHCONV"] == "1"
    assert env["MSYS2_ARG_CONV_EXCL"] == "*"


def test_node_sftp_put_passes_remote_path_unmangled(tmp_path):
    """The remote POSIX path must reach `node sftp_put.js` argv verbatim
    (no Git-bash `/tmp/...` → `C:\\...` mangling) and the subprocess must
    be spawned with the MSYS-safe env."""
    from dcent_toolbox.transport import ssh_session

    f = tmp_path / "pkg"
    f.write_bytes(b"x" * 16)
    seen = {}

    class _FakeProc:
        returncode = 0

        async def communicate(self):
            seen["communicate_calls"] = seen.get("communicate_calls", 0) + 1
            return (b"", b"")

        async def wait(self):
            seen["wait_calls"] = seen.get("wait_calls", 0) + 1
            return self.returncode

    async def _fake_create(*args, **kwargs):
        seen["argv"] = args
        seen["env"] = kwargs.get("env")
        return _FakeProc()

    with patch("asyncio.create_subprocess_exec", _fake_create):
        ok = _run(
            ssh_session._node_sftp_put(
                "203.0.113.25", "root", "root", str(f),
                "/tmp/dcentrald_runtime", 30.0,
            )
        )
    assert ok is True
    assert "/tmp/dcentrald_runtime" in seen["argv"], (
        "the remote POSIX path must be passed to sftp_put.js verbatim"
    )
    assert seen["env"]["MSYS_NO_PATHCONV"] == "1"
    assert seen["communicate_calls"] == 1
    assert seen["wait_calls"] == 1


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
