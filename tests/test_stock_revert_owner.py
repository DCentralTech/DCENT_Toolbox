# SPDX-License-Identifier: GPL-3.0-only
"""Execute the real retained-owner shell only inside a private host fixture."""
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import uuid

import pytest

from dcent_toolbox.core import stock_revert_transaction as tx
from dcent_toolbox.core.stock_revert_ssh import ParamikoStockRevertAdapter, StockRevertSshConfig
from tests.test_stock_revert_ssh import Channel, Key


@pytest.mark.parametrize("previous", ["none", "ours", "foreign", "active", "extra-file"])
def test_real_shell_only_reclaims_our_abandoned_lock(previous):
    if os.name == "nt":
        if not shutil.which("wsl.exe"):
            pytest.skip("WSL is needed for the private POSIX lock fixture")
        shell = ["wsl.exe", "-e", "bash", "-s"]
    else:
        if os.geteuid() != 0:
            pytest.skip("the root-owned directory contract needs an isolated root test runner")
        shell = ["bash", "-s"]
    class Peer:
        _client = None
        fault = None
        def get_transport(self): return self
        def consume(self, *_args): return False
        def open_session(self, **_kwargs):
            class Recorder(Channel):
                def exec_command(channel, command):
                    self.command = command
                    super().exec_command(command)
            return Recorder(self)
    peer = Peer()
    peer._client = peer
    config = StockRevertSshConfig("192.0.2.1", Path("unused"), hashlib.sha256(Key().asbytes()).hexdigest())
    adapter = ParamikoStockRevertAdapter(config, transport=peer)
    adapter.proc_mtd_rows = lambda: tuple((row.name, row.size) for row in tx.S19K_AML_6MTD.rows)
    adapter._claim_write_owner()
    root = "/tmp/dcent-owner-test-" + uuid.uuid4().hex
    command = peer.command.replace("/run/", root + "/run/").replace("/etc/init.d/S82dcentrald", root + "/S82")
    assert "/run/" not in command.replace(root + "/run/", "")
    assert "/etc/init.d/" not in command
    prelude = ""
    if previous != "none":
        prelude = f"mkdir -m700 {root}/run/dcentos-sysupgrade.lock\n"
    if previous in ("ours", "active", "extra-file"):
        prelude += f"printf '%s\\n' dcent-stock-revert/v1 > {root}/run/dcentos-sysupgrade.lock/stock-revert-owner\n"
    if previous == "extra-file":
        prelude += f"touch {root}/run/dcentos-sysupgrade.lock/other-owner\n"
    if previous == "active":
        prelude += f"flock {root}/run/dcent-stock-revert.lock sh -c 'touch {root}/held; sleep 2' &\nwhile [ ! -f {root}/held ]; do sleep 0.01; done\n"
    expected = 0 if previous in ("none", "ours") else 1
    script = f"""set -eu
umask 077
mkdir -p {root}/run/dcentos/hardware-locks
trap 'rm -rf {root}' EXIT
cat > {root}/S82 <<'OWNER'
#!/bin/sh
printf '%s\\n' "$1" >> {root}/owner-calls
OWNER
chmod 700 {root}/S82
{prelude}
status=0
printf '%s\\n' 'touch {root}/mutation' | sh -c {shlex.quote(command)} > {root}/output 2> {root}/errors || status=$?
if [ {expected} = 0 ]; then
    [ "$status" = 0 ]
    [ -f {root}/mutation ]
    [ "$(cat {root}/owner-calls)" = "$(printf 'stop\\nsafety')" ]
    [ ! -e {root}/run/dcentos-sysupgrade.lock ]
else
    [ "$status" != 0 ]
    [ ! -e {root}/mutation ]
    [ ! -e {root}/owner-calls ]
fi
wait
"""
    result = subprocess.run(shell, input=script.encode(), capture_output=True, timeout=20)
    assert result.returncode == 0, result.stderr.decode(errors="replace")
