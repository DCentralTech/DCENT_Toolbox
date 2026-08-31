# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Custom payload execution — run arbitrary scripts on miners via web upload.

Requires signature bypass already applied (or pre-July 2019 firmware).
"""

from __future__ import annotations

from dcent_toolbox.unlocks.payload_builder import build_runme_tar


def build_custom_payload(
    script_content: str,
    name: str = "dcentos-custom",
) -> bytes:
    """Build a custom payload tar.gz with arbitrary runme.sh content.

    The script will be executed as root on the miner via the web
    upgrade mechanism. Output is captured to /tmp/upgrade_result.
    """
    return build_runme_tar(script_content, name=name)
