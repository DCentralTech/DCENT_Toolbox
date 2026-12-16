"""Large-file upload-integrity / fail-closed regression suite.

CONTEXT (operator-authorized persistent NAND flash of the live home
Antminer S19j Pro lab unit, am2 Zynq, BraiinsOS, `dropbear_2020.81`):

The F-1 executor uploads the 26,439,680-byte sysupgrade tarball to
lab unit over the Node-direct path → `_node_sftp_put` → `tools/sftp_put.js`.
On lab unit's ancient dropbear the OLD `sftp_put.js` consistently
truncated the upload to exactly 21,405,696 bytes (~19% lost) and
**reported success** (exit 0), because:

  * it piped the file into `cat > <remote>` over an exec channel and
    called `stream.stdin.end()` as soon as ssh2 *accepted* the last
    chunk into its internal buffer — not when the remote `cat` had
    consumed it. With a 26 MB payload, outbound data sat window-blocked
    in ssh2's buffer while EOF/close was sent, so dropbear tore stdin
    down before the queued tail flushed → `cat` saw EOF early; and
  * success was judged by `cat`'s exit 0 (always 0 on early EOF) +
    `ls -la` text, with NO remote size comparison.

The FIX (`tools/sftp_put.js`):
  (a) prefer the SFTP subsystem (`sftp.fastPut`) — windowed/acked/
      ordered, resolves only when complete — + a remote `wc -c` check;
  (b) for dropbear without sftp-server (the lab unit case) a CORRECT
      chunked-exec transfer: real awaited backpressure, `stdin.end()`
      ONLY after the final write callback, drain the readable side so
      ssh2 emits 'close', then a remote `wc -c` size confirmation;
  (c) exit NON-ZERO on ANY short/incomplete transfer (remote != local).

These tests pin the Python fail-closed contract end-to-end:

  * `_node_sftp_put` propagates `sftp_put.js`'s non-zero exit as False
    (never silent success);
  * `NodeSSHSession.upload_file` / `upload_bytes` ALSO do an
    independent remote byte-count readback vs the local size and RAISE
    on mismatch — so a truncated upload fails CLOSED at *upload time*
    (the earliest point), not only at the on-target combined-runner
    SHA gate (defense in depth);
  * the executor's `node_direct` upload path routes through that
    size-verified `upload_file`;
  * zero-paramiko + no-brick + exit-code-fidelity semantics unchanged.

A real-subprocess test of `tools/sftp_put.js` proves a truncated
transfer makes the script exit non-zero (skipped when `node`/`ssh2`
are unavailable — the logic is also covered by the Python wrappers and
by the JS-level dropbear-emulation harness documented in the session
report).
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from dcent_toolbox.transport.ssh_session import (
    NodeSSHSession,
    _RC_MARKER,
    _node_sftp_put,
)


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# 1. `_node_sftp_put` propagates the sftp_put.js exit code faithfully.
#    A non-zero exit (truncated/short upload) MUST become False — never
#    a silent True.
# ---------------------------------------------------------------------------


class _FakeProc:
    def __init__(self, returncode: int):
        self.returncode = returncode

    async def communicate(self):
        return (b"", b"")

    async def wait(self):
        return self.returncode


def _patch_subprocess(returncode: int):
    async def _fake_create(*args, **kwargs):
        return _FakeProc(returncode)

    return patch("asyncio.create_subprocess_exec", _fake_create)


def test_node_sftp_put_zero_exit_is_true(tmp_path):
    f = tmp_path / "pkg.tar"
    f.write_bytes(b"x" * 1024)
    with _patch_subprocess(0):
        ok = _run(
            _node_sftp_put("1.2.3.4", "root", "root", str(f), "/tmp/pkg.tar", 30.0)
        )
    assert ok is True


def test_node_sftp_put_nonzero_exit_is_false_fail_closed(tmp_path):
    """sftp_put.js exit 1 (the truncation-detected fail-closed exit)
    MUST surface as False — a truncated upload is NEVER success."""
    f = tmp_path / "pkg.tar"
    f.write_bytes(b"x" * 1024)
    with _patch_subprocess(1):
        ok = _run(
            _node_sftp_put("1.2.3.4", "root", "root", str(f), "/tmp/pkg.tar", 30.0)
        )
    assert ok is False, (
        "a non-zero sftp_put.js exit (truncation fail-closed) must NOT "
        "be reported as a successful upload"
    )


def test_node_sftp_put_timeout_is_false_fail_closed(tmp_path):
    f = tmp_path / "pkg.tar"
    f.write_bytes(b"x" * 16)

    async def _hang_create(*a, **k):
        class _P:
            returncode = None

            def __init__(self):
                self.terminal = asyncio.Event()

            async def communicate(self):
                await self.terminal.wait()
                return (b"", b"")

            # A real Process settles its retained communicator on terminal
            # exit. Model both TERM and KILL instead of an unrelated sleep.
            def terminate(self):
                self.returncode = -15
                self.terminal.set()

            def kill(self):
                self.returncode = -9
                self.terminal.set()

            async def wait(self):
                await self.terminal.wait()
                return self.returncode

        return _P()

    with patch("asyncio.create_subprocess_exec", _hang_create):
        ok = _run(
            _node_sftp_put("1.2.3.4", "root", "root", str(f), "/tmp/pkg.tar", 0.01)
        )
    assert ok is False


# ---------------------------------------------------------------------------
# 2. `NodeSSHSession.upload_file` — independent remote byte-count
#    readback vs local size; RAISES on mismatch. This is the
#    upload-time fail-closed gate (defense in depth, earliest point).
# ---------------------------------------------------------------------------


def _patch_node_sftp_put(result: bool):
    async def _fake(ip, user, password, local_path, remote_path, timeout):
        return result

    return patch(
        "dcent_toolbox.transport.ssh_session._node_sftp_put", _fake
    )


def _patch_exec_with_rc(handler):
    """Patch _node_ssh_exec so NodeSSHSession._exec_with_rc parses a
    real sentinel — handler(cmd) -> (rc:int, body:str)."""

    async def _stub(ip, user, password, wrapped, timeout):
        # NodeSSHSession wraps cmd as:
        #   <cmd>\n__rc=$?; echo; echo __DCENT_NODE_RC__${__rc}
        inner = wrapped.split("\n__rc=$?;")[0]
        rc, body = handler(inner)
        return f"{body}\n\n{_RC_MARKER}{rc}"

    return patch("dcent_toolbox.transport.ssh._node_ssh_exec", _stub)


def test_upload_file_size_match_succeeds(tmp_path):
    f = tmp_path / "pkg.tar"
    f.write_bytes(b"A" * 26439680)  # the real lab unit package size
    sess = NodeSSHSession("203.0.113.109")
    sess._connected = True

    def remote(cmd: str):
        if cmd.startswith("wc -c < "):
            return 0, str(26439680)  # remote == local
        return 0, ""

    with _patch_node_sftp_put(True), _patch_exec_with_rc(remote):
        _run(sess.upload_file(str(f), "/tmp/pkg.tar"))  # must NOT raise


def test_upload_file_truncated_remote_raises_fail_closed(tmp_path):
    """SAFETY-CRITICAL: the EXACT lab unit failure — sftp_put.js (somehow)
    reports ok but the remote file is short (21,405,696 of 26,439,680).
    upload_file MUST raise (fail closed at upload time)."""
    f = tmp_path / "pkg.tar"
    f.write_bytes(b"A" * 26439680)
    sess = NodeSSHSession("203.0.113.109")
    sess._connected = True

    def remote(cmd: str):
        if cmd.startswith("wc -c < "):
            return 0, str(21405696)  # the consistent lab unit truncation
        return 0, ""

    with _patch_node_sftp_put(True), _patch_exec_with_rc(remote):
        with pytest.raises(RuntimeError, match="size mismatch"):
            _run(sess.upload_file(str(f), "/tmp/pkg.tar"))


def test_upload_file_sftp_put_false_raises_fail_closed(tmp_path):
    """When sftp_put.js itself exits non-zero (the post-fix truncation
    behaviour), `_node_sftp_put` -> False -> upload_file RAISES."""
    f = tmp_path / "pkg.tar"
    f.write_bytes(b"A" * 4096)
    sess = NodeSSHSession("203.0.113.109")
    sess._connected = True

    def remote(cmd: str):
        return 0, ""

    with _patch_node_sftp_put(False), _patch_exec_with_rc(remote):
        with pytest.raises(RuntimeError, match="upload failed"):
            _run(sess.upload_file(str(f), "/tmp/pkg.tar"))


def test_upload_bytes_truncated_remote_raises_fail_closed():
    """`upload_bytes` (used for staged scripts) has the same integrity
    gate as `upload_file` — a short remote raises before chmod."""
    data = b"Z" * (5 * 1024 * 1024)
    sess = NodeSSHSession("203.0.113.109")
    sess._connected = True

    def remote(cmd: str):
        if cmd.startswith("wc -c < "):
            return 0, str(len(data) - 999999)  # short
        return 0, ""

    with _patch_node_sftp_put(True), _patch_exec_with_rc(remote):
        with pytest.raises(RuntimeError, match="size mismatch"):
            _run(sess.upload_bytes(data, "/tmp/staged"))


# ---------------------------------------------------------------------------
# 3. The executor's node_direct upload path is size-verified — i.e. it
#    routes through the size-verified NodeSSHSession.upload_file, so a
#    truncated tarball upload makes write_target_sysupgrade fail closed
#    (return None; env NOT flipped) at upload time.
# ---------------------------------------------------------------------------


def test_executor_node_direct_upload_path_is_size_verified(tmp_path):
    """A truncated 26 MB tarball upload on a lab unit-shape target must
    make the executor write path return None (install FAILED) — caught
    at UPLOAD time via the size-verified NodeSSHSession.upload_file,
    before any NAND write / env flip. Zero paramiko."""
    import re

    from dcent_toolbox.core import installer
    from dcent_toolbox.core.miner import Miner
    from dcent_toolbox.unlocks import firmware_backup

    image = tmp_path / "dcentos-sysupgrade-am2-s19jpro.tar"
    image.write_bytes(b"P" * 26439680)

    # Ban ALL paramiko (the lab unit reality — paramiko is poison there).
    import paramiko as _pmk

    class _Poison:
        def __init__(self, *a, **k):
            raise AssertionError("ZERO-PARAMIKO VIOLATION")

    import dcent_toolbox.transport.ssh as _ssh_mod
    import dcent_toolbox.transport.ssh_session as _sess_mod

    truncated = {"hit": False}

    async def fake_node_exec(ip, user, password, wrapped, timeout):
        # Only root:root works (the lab unit cred). Emit a real rc sentinel.
        if (user, password) != ("root", "root"):
            return None
        inner = wrapped.split("\n__rc=$?;")[0]
        if "__DCENT_NODE_DIRECT_PROBE__" in inner:
            return f"__DCENT_NODE_DIRECT_PROBE__\n\n{_RC_MARKER}0"
        if "__DCENT_NODE_PROBE__" in inner:
            return f"__DCENT_NODE_PROBE__\n\n{_RC_MARKER}0"
        if inner.startswith("df -Pk /tmp "):
            # Supply the real staging preflight's POSIX df contract so this
            # control reaches upload integrity, before any flash operation.
            return ("Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                    "tmpfs 1048576 4096 1044480 1% /tmp\n"
                    f"\n{_RC_MARKER}0")
        # NodeSSHSession.upload_file's integrity readback is
        # `wc -c < <remote> 2>/dev/null || echo -1` (path NOT shell-
        # quoted). Match that exact form.
        if re.search(r"wc -c < \S+", inner):
            # The post-upload integrity readback reports a SHORT file —
            # exactly the lab unit truncation (21,405,696 of 26,439,680).
            truncated["hit"] = True
            return f"21405696\n\n{_RC_MARKER}0"
        return f"\n\n{_RC_MARKER}0"

    async def fake_node_put(ip, user, password, lp, rp, t):
        # sftp_put.js "succeeded" from its own POV (worst case: the
        # script bug we fixed) — the Python size-verify must still
        # catch the short remote and fail closed.
        return (user, password) == ("root", "root")

    async def fake_sleep(_s):
        return None

    with patch.object(_pmk, "SSHClient", _Poison):
        with patch.object(_ssh_mod, "_node_ssh_exec", fake_node_exec):
            with patch.object(_sess_mod, "_node_sftp_put", fake_node_put):
                with patch.object(
                    firmware_backup.asyncio, "sleep", fake_sleep
                ):
                    result = _run(
                        firmware_backup.write_target_sysupgrade(
                            Miner(ip="203.0.113.109", model="Antminer S19j Pro"),
                            image,
                            tmp_path / "artifacts",
                            password="root",
                            reboot_wait_s=0.0,
                            verify_polls=1,
                            verify_poll_interval_s=0.0,
                        )
                    )

    assert result is None, (
        "a truncated tarball upload MUST fail the install (return None) "
        "at upload time — never a NAND write, never an env flip"
    )
    assert truncated["hit"] is True, (
        "the size-verify readback must have run (proves the executor "
        "node_direct upload path is size-verified, not blind)"
    )


# ---------------------------------------------------------------------------
# 4. Real-subprocess proof: tools/sftp_put.js exits NON-ZERO on a
#    truncated transfer (skipped if node/ssh2 unavailable — the logic
#    is also covered by 1-3 above and the JS dropbear-emulation harness
#    documented in the session report).
# ---------------------------------------------------------------------------


def _have_node_and_ssh2() -> tuple[Path, Path] | None:
    if shutil.which("node") is None:
        return None
    from dcent_toolbox.transport.ssh import find_node_tool

    sp = find_node_tool("sftp_put.js")
    if sp is None:
        return None
    # ssh2 must resolve from the tools/ dir.
    try:
        subprocess.run(
            ["node", "-e", "require('ssh2')"],
            cwd=str(sp.parent),
            check=True,
            capture_output=True,
            timeout=15,
        )
    except Exception:
        return None
    return sp, sp.parent


_HARNESS = r"""
const { Server } = require('ssh2');
const { generateKeyPairSync } = require('crypto');
const fs=require('fs'),os=require('os'),path=require('path');
const { execFile } = require('child_process');
const TRUNC = parseInt(process.env.HARNESS_TRUNCATE_AT||'0',10);
const FAIL_CHMOD = process.env.HARNESS_CHMOD_FAILURE === '1';
const STORE = fs.mkdtempSync(path.join(os.tmpdir(),'pyh-'));
const key=generateKeyPairSync('rsa',{modulusLength:2048,
  privateKeyEncoding:{type:'pkcs1',format:'pem'},
  publicKeyEncoding:{type:'pkcs1',format:'pem'}});
const srv=new Server({hostKeys:[key.privateKey]},(c)=>{
  c.on('error',()=>{});
  c.on('authentication',a=>a.accept());
  c.on('ready',()=>{ c.on('session',acc=>{ const s=acc();
    s.on('sftp',(a,r)=>r()); s.on('subsystem',(a,r)=>r());
    s.on('exec',(a,r,info)=>{ const st=a(); st.on('error',()=>{});
      const mC=info.command.match(/^cat > '([^']+)'/);
      const mW=info.command.match(/^wc -c < '([^']+)'/);
      if(mC){ const fp=path.join(STORE,'f'); const ws=fs.createWriteStream(fp);
        let n=0; st.on('data',d=>{ let x=d;
          if(TRUNC>0){ if(n>=TRUNC)return;
            if(n+x.length>TRUNC)x=x.subarray(0,TRUNC-n);} n+=x.length; ws.write(x);});
        st.on('end',()=>ws.end(()=>{st.exit(0);st.end();})); }
      else if(mW){ let z=-1; try{z=fs.statSync(path.join(STORE,'f')).size;}catch(e){}
        st.write(String(z)+'\n'); st.exit(0); st.end(); }
      else if(info.command.startsWith('chmod +x ')) {
        // The normal Windows protocol fixture emulates its remote POSIX shell;
        // the real-shell failure regression below requires a POSIX test host.
        if (process.platform === 'win32') {
          st.write('__DCENT_PUT_OK__\n'); st.exit(0); st.end(); return;
        }
        // Execute the actual helper shell syntax against an owned ordinary file.
        // The failure case maps to an absent owned path, making real chmod fail;
        // a trailing unconditional echo must not turn that failure into success.
        const remote = "'/tmp/pkg.tar'";
        if (!info.command.includes(remote)) { st.exit(125); st.end(); return; }
        const target = path.join(STORE, FAIL_CHMOD ? 'absent' : 'f');
        const quoted = "'" + target.replace(/'/g, "'\\''") + "'";
        const command = info.command.replace(remote, quoted);
        execFile('/bin/sh', ['-c', command], { timeout:5000, maxBuffer:65536 }, (error, out, err) => {
          if(out) st.write(out);
          if(err) st.stderr.write(err);
          st.exit(error ? (Number.isInteger(error.code) ? error.code : 125) : 0);
          st.end();
        });
      }
      else { st.write('__DCENT_PUT_OK__\n'); st.exit(0); st.end(); }
    });
  }); });
});
srv.listen(0,'127.0.0.1',function(){console.log('READY '+this.address().port);});
"""


def _run_sftp_put_against_harness(
    sp: Path, tools_dir: Path, tmp_path: Path, truncate_at: int,
    *, chmod_failure: bool = False,
) -> int:
    import os
    import time
    import uuid

    # Node resolves `require('ssh2')` from the SCRIPT's directory
    # (__dirname), not cwd — so the harness MUST live next to
    # tools/node_modules. Use a unique name + clean it up.
    harness = tools_dir / f".pytest_sftp_harness_{uuid.uuid4().hex}.js"
    harness.write_text(_HARNESS)
    big = tmp_path / "pkg.tar"
    big.write_bytes(b"\xa5" * (2 * 1024 * 1024))  # 2 MiB (fast, still chunked)

    env = dict(os.environ)
    if truncate_at:
        env["HARNESS_TRUNCATE_AT"] = str(truncate_at)
    if chmod_failure:
        env["HARNESS_CHMOD_FAILURE"] = "1"
    hp = subprocess.Popen(
        ["node", str(harness)],
        cwd=str(tools_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        text=True,
    )
    try:
        port = None
        deadline = time.time() + 15
        while time.time() < deadline:
            line = hp.stdout.readline()
            if line.startswith("READY "):
                port = int(line.split()[1])
                break
        assert port is not None, "harness did not start"

        run_env = dict(os.environ)
        run_env["DCENT_SFTP_PUT_PORT"] = str(port)
        r = subprocess.run(
            ["node", str(sp), "127.0.0.1", "root", "root",
             str(big), "/tmp/pkg.tar"],
            cwd=str(tools_dir),
            capture_output=True,
            timeout=60,
            env=run_env,
            text=True,
        )
        return r.returncode
    finally:
        try:
            if hp.poll() is None:
                hp.kill()
            hp.wait(timeout=5)
        finally:
            if hp.stdout is not None:
                hp.stdout.close()
            if hp.stderr is not None:
                hp.stderr.close()
            try:
                harness.unlink()
            except OSError:
                pass


def test_sftp_put_js_full_transfer_exits_zero(tmp_path):
    env = _have_node_and_ssh2()
    if env is None:
        pytest.skip("node/ssh2 unavailable; covered by Python wrappers")
    sp, tools_dir = env
    rc = _run_sftp_put_against_harness(sp, tools_dir, tmp_path, truncate_at=0)
    assert rc == 0, "a complete transfer over no-sftp dropbear must exit 0"


def test_sftp_put_js_truncated_transfer_exits_nonzero(tmp_path):
    """The load-bearing fail-closed proof: a dropbear that truncates the
    `cat` stream makes sftp_put.js exit NON-ZERO (so `_node_sftp_put`
    returns False and the install fails closed)."""
    env = _have_node_and_ssh2()
    if env is None:
        pytest.skip("node/ssh2 unavailable; covered by Python wrappers")
    sp, tools_dir = env
    rc = _run_sftp_put_against_harness(
        sp, tools_dir, tmp_path, truncate_at=1_500_000
    )
    assert rc != 0, (
        "a TRUNCATED transfer MUST exit non-zero — a short upload must "
        "NEVER be reported as success on a NAND-flash path"
    )


def test_sftp_put_js_remote_chmod_failure_exits_nonzero(tmp_path):
    import os

    if os.name == "nt":
        pytest.skip("actual POSIX-shell failure control requires a POSIX test host")
    env = _have_node_and_ssh2()
    if env is None:
        pytest.skip("node/ssh2 unavailable; real ARM wire control is separate")
    sp, tools_dir = env
    rc = _run_sftp_put_against_harness(
        sp, tools_dir, tmp_path, truncate_at=0, chmod_failure=True
    )
    assert rc != 0, "remote chmod failure must not be masked by its confirmation echo"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
