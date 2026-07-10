# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-14: parse_network / resolve_targets must reject bogus target specs.

Previously ``parse_network("999.999.999.999")`` and ``.../33`` were
accepted verbatim and turned into "live" scan targets. They now fail
closed with a clean ``ValueError`` (rendered by the CLI dispatch as a
plain ``Error:`` line, not a traceback).
"""

from __future__ import annotations

import argparse
import io
from contextlib import redirect_stderr, redirect_stdout

import pytest

from dcent_toolbox.utils.network import parse_network
from dcent_toolbox.utils.targets import resolve_targets


_BOGUS = [
    "999.999.999.999",          # octet > 255
    "10.0.0.0/33",              # IPv4 prefix > 32
    "192.168.1.abc",            # non-numeric octet
    "192.168.1.1-999",          # range endpoint octet > 255
    "192.168.1.1-192.168.1.abc",  # range endpoint not an IP
    "1.2.3",                    # too few octets
]


@pytest.mark.parametrize("spec", _BOGUS)
def test_parse_network_rejects_bogus_spec(spec):
    with pytest.raises(ValueError) as exc:
        parse_network(spec)
    msg = str(exc.value)
    assert "invalid target spec" in msg
    assert repr(spec) in msg
    assert "IP, CIDR, or" in msg


@pytest.mark.parametrize("spec", _BOGUS)
def test_resolve_targets_rejects_bogus_spec(spec):
    with pytest.raises(ValueError):
        resolve_targets([spec])


@pytest.mark.parametrize(
    "spec",
    [
        "192.168.1.100",
        "192.168.1.0/24",
        "10.0.0.0/28",
        "192.168.1.100-192.168.1.110",
        "192.168.1.100-110",
        "192.168.1.5/24",  # host bits set — strict=False keeps this forgiving
    ],
)
def test_parse_network_accepts_valid_spec(spec):
    ips = parse_network(spec)
    assert ips  # non-empty for every valid form
    assert all(isinstance(ip, str) for ip in ips)


def test_cli_dispatch_renders_clean_error_not_traceback():
    """A bogus target on a real command surfaces `Error:` cleanly, exit 1."""
    from dcent_toolbox.cli import app

    out = io.StringIO()
    err = io.StringIO()
    with pytest.raises(SystemExit) as exc:
        with redirect_stdout(out), redirect_stderr(err):
            app.main(["info", "999.999.999.999", "--json"])
    # dispatch catches the ValueError, prints `Error:`, exits 1.
    assert exc.value.code == 1
    combined = out.getvalue() + err.getvalue()
    assert "invalid target spec" in combined
    assert "Error" in combined
    # No raw Python traceback leaked to the operator.
    assert "Traceback (most recent call last)" not in combined
