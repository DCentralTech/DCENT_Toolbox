# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CGMiner API enabler — enables port 4028 on locked miners.

Uploaded via the web interface after signature bypass is applied.
Modifies bmminer/cgminer config to enable API listen on all interfaces.
"""

from __future__ import annotations

from dcent_toolbox.unlocks.payload_builder import build_runme_tar


API_ENABLER_SCRIPT = '''#!/bin/sh
# DCENTos API Enabler — enables CGMiner API on port 4028
# D-Central Technologies, 2026
{
    echo "DCENTos API Enabler v2.0"
    for conf in /config/bmminer.conf /config/cgminer.conf; do
        if [ -f "$conf" ]; then
            if grep -q "api-listen" "$conf"; then
                sed -i 's/"api-listen".*:.*false/"api-listen" : true/' "$conf"
            fi
            if grep -q "api-allow" "$conf"; then
                sed -i 's/"api-allow".*:.*"[^"]*"/"api-allow" : "W:0\\/0"/' "$conf"
            fi
            echo "Updated $conf"
        fi
    done
    echo "API will be available after bmminer restart"
    echo "Port 4028 (CGMiner JSON-RPC) is now accessible"
} > /tmp/upgrade_result 2>&1
'''


def build_api_enabler() -> bytes:
    """Build the API enabler tar.gz package."""
    return build_runme_tar(API_ENABLER_SCRIPT, name="dcentos-api-enabler")
