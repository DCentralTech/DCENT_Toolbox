# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SSH enabler — enables Dropbear SSH on locked Bitmain miners.

Uploaded via the web interface after signature bypass is applied.
Generates a tar.gz with runme.sh that enables and starts Dropbear.
"""

from __future__ import annotations

from dcent_toolbox.unlocks.payload_builder import build_runme_tar


SSH_ENABLER_SCRIPT = '''#!/bin/sh
# DCENTos SSH Enabler — enables SSH on locked Bitmain S9
# D-Central Technologies, 2026
{
    echo "DCENTos SSH Enabler v2.0"
    echo ""
    if [ -f /etc/default/dropbear ]; then
        sed -i 's/NO_START=1/NO_START=0/' /etc/default/dropbear
        echo "Dropbear auto-start enabled"
    fi
    mkdir -p /etc/dropbear
    if [ ! -f /etc/dropbear/dropbear_rsa_host_key ]; then
        dropbearkey -t rsa -f /etc/dropbear/dropbear_rsa_host_key 2>/dev/null
        echo "RSA host key generated"
    fi
    if ! pidof dropbear >/dev/null 2>&1; then
        /usr/sbin/dropbear -p 22 2>/dev/null
        sleep 1
    fi
    if pidof dropbear >/dev/null 2>&1; then
        echo ""
        echo "SUCCESS: SSH is now enabled on port 22"
        echo "Connect with: ssh root@$(hostname -i 2>/dev/null || echo '<miner_ip>')"
        echo "Password: admin (default Bitmain)"
    else
        echo "WARNING: Could not start SSH daemon"
    fi
} > /tmp/upgrade_result 2>&1
'''


def build_ssh_enabler() -> bytes:
    """Build the SSH enabler tar.gz package."""
    return build_runme_tar(SSH_ENABLER_SCRIPT, name="dcentos-ssh-enabler")
