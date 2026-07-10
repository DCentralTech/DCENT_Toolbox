# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent fund`` — support open-source D-Central firmware & tooling.

DCENT_Toolbox is given away under GPL-3.0: no cloud, no DevFee, no
lock-in. This command prints how to keep that work alive — a link to
D-Central's *Fund the Sovereign Stack* page, the supporter tiers, and a
reminder that you can contribute in Bitcoin (on-chain or Lightning) or
by card.

It is **local-only and offline-safe**: it never contacts a miner, never
opens a socket, sends no telemetry, and prints only static text. The URL
is inert — nothing is fetched. Distinct from ``dcent support`` (the
hardware/firmware *support matrix*); this is the *funding* command.

Examples
--------
    dcent fund                 # the supporter card (coloured to a tty)
    dcent fund --json          # machine-readable
    dcent fund --qr            # scannable QR of the contribute link
    dcent fund --no-color      # plain ASCII
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# Stable, attributed contribution links (inert text — never fetched here).
HUB_URL = "https://d-central.tech/fund/"
CONTRIBUTE_URL = "https://d-central.tech/fund/go?source=dcent_toolbox&placement=cli"

TIERS = [
    ("Supporter", 9.99, "individuals, home miners & makers"),
    ("Contributor", 29.99, "builders, testers, technicians"),
    ("Commercial Patron", 49.99, "businesses profiting from the open work"),
]

_GLOW = "\033[1;38;2;247;147;26m"  # bold bitcoin-orange #f7931a
_DIM = "\033[2m"
_RESET = "\033[0m"


def _should_color(args: argparse.Namespace | None) -> bool:
    """True only for interactive, colour-capable, opt-in runs."""
    if args is not None and getattr(args, "no_color", False):
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if "pytest" in sys.modules:
        return False
    isatty = getattr(sys.stdout, "isatty", None)
    return bool(callable(isatty) and isatty())


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register ``dcent fund [--json] [--qr] [--no-color]``."""
    p = subparsers.add_parser(
        "fund",
        help="Support open-source D-Central firmware & tooling (Bitcoin or card)",
        description=(
            "Print how to fund D-Central's open-source work — the "
            "Fund the Sovereign Stack page, supporter tiers, and Bitcoin/"
            "card contribution link. Local-only, offline-safe, no telemetry. "
            "Not to be confused with `dcent support` (the hardware support "
            "matrix)."
        ),
    )
    p.add_argument("--json", dest="as_json", action="store_true", help="Machine-readable JSON output.")
    p.add_argument("--qr", dest="show_qr", action="store_true", help="Render a scannable QR of the contribute link.")
    p.add_argument("--no-color", dest="no_color", action="store_true", help="Force plain ASCII output.")
    p.set_defaults(func=run)


def _payload() -> dict:
    return {
        "product": "DCENT_Toolbox",
        "license": "GPL-3.0",
        "message": "Open-source, GPL-3.0. No cloud, no DevFee, no lock-in. If it helps you, keep it alive.",
        "contribute_url": CONTRIBUTE_URL,
        "hub_url": HUB_URL,
        "methods": ["bitcoin-onchain", "bitcoin-lightning", "card"],
        "currency": "CAD",
        "tiers": [{"name": n, "monthly": a, "for": who} for (n, a, who) in TIERS],
        "note": "Contributions fund development & maintenance; they do not change your rights under the licence. Commercial use is always free.",
    }


def _render_qr(url: str) -> str | None:
    """Return an ASCII/UTF QR for *url*, or None if no QR library is present."""
    for modname in ("segno", "qrcode"):
        try:
            mod = __import__(modname)
        except Exception:
            continue
        try:
            if modname == "segno":
                import io

                buf = io.StringIO()
                mod.make(url, error="m").terminal(buf, compact=True)
                return buf.getvalue()
            # qrcode
            q = mod.QRCode(border=2)
            q.add_data(url)
            q.make(fit=True)
            import io

            buf = io.StringIO()
            q.print_ascii(out=buf, invert=True)
            return buf.getvalue()
        except Exception:
            return None
    return None


def run(args: argparse.Namespace) -> None:
    if getattr(args, "as_json", False):
        sys.stdout.write(json.dumps(_payload(), indent=2) + "\n")
        return

    color = _should_color(args)
    g = _GLOW if color else ""
    d = _DIM if color else ""
    r = _RESET if color else ""

    out = sys.stdout
    out.write(f"\n{g}  ⚡ Fund the Sovereign Stack — support open firmware{r}\n\n")
    out.write("  DCENT_Toolbox is open-source (GPL-3.0). No cloud, no DevFee, no lock-in.\n")
    out.write("  If it helps you, help keep it alive — in Bitcoin or by card.\n\n")
    out.write(f"  {g}Contribute{r}   {CONTRIBUTE_URL}\n")
    out.write(f"  {d}Learn more{r}   {HUB_URL}\n\n")
    for name, amt, who in TIERS:
        out.write(f"    {name:<18} CAD ${amt:<6.2f}/mo  {d}— {who}{r}\n")
    out.write("\n  Bitcoin (on-chain or Lightning) or card — your choice.\n")
    out.write(
        f"  {d}Contributing funds development & maintenance; it doesn't change your\n"
        f"  rights under the licence. Commercial use is always free.{r}\n\n"
    )

    if getattr(args, "show_qr", False):
        qr = _render_qr(CONTRIBUTE_URL)
        if qr:
            out.write(qr if qr.endswith("\n") else qr + "\n")
            out.write(f"  {d}Scan to contribute.{r}\n\n")
        else:
            out.write(
                f"  {d}(Install `segno` or `qrcode` for a scannable code — "
                f"or just open the link above.){r}\n\n"
            )
