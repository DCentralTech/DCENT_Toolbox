# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent doctor <ip> — canonical first-step diagnostic orchestrator.

Every persona (recovery tech / hacker / home miner / fleet op / bench
dev) currently runs 6-10 commands and stitches the output by hand:

  dcent detect <ip>
  dcent fingerprint <ip>
  dcent info <ip>
  dcent password <ip>
  dcent audit <ip>
  dcent probe <ip>
  dcent verify-mining <ip>
  ...

``dcent doctor`` is the single orchestrator that runs them in parallel
and emits a unified report with a suggested-next-commands footer.

Hard guarantees
---------------
* Doctor never crashes. Sub-check exceptions become ``status=error``
  rows; the report is always emitted.
* Read-only. No mutations on the target.

Output formats
--------------
* ``--rich`` (default) — colorized Rich table with severity badges.
* ``--markdown`` — Markdown body suitable for a support bundle.
* ``--json`` — automation-friendly JSON envelope.

``--output <path>`` writes to disk; the format is inferred from the
file extension when one of ``--markdown`` / ``--json`` is not
explicitly specified.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console

from dcent_toolbox.core.doctor import (
    DoctorReport,
    doctor_exit_code,
    run_doctor,
    run_doctor_batch,
)
from dcent_toolbox.core.doctor_renderer import (
    render_json,
    render_markdown,
    render_rich,
)
from dcent_toolbox.utils.network import parse_network


def register(subparsers: argparse._SubParsersAction) -> None:
    """argparse register hook — wired in by ``cli/commands/__init__.py``."""
    p = subparsers.add_parser(
        "doctor",
        help=(
            "Canonical first-step diagnostic orchestrator "
            "(preflight + fingerprint + verify-mining + audit + ...)"
        ),
        description=(
            "Run every read-only diagnostic in parallel against a target "
            "and emit a unified Markdown / JSON / Rich report with a "
            "suggested-next-commands footer. Never crashes; partial-result "
            "tolerant. Replaces the manual 6-to-10-command first-pass every "
            "persona currently has to stitch together."
        ),
    )
    p.add_argument(
        "targets",
        nargs="+",
        help=(
            "Target IP(s), CIDR range (e.g. 203.0.113.0/24), IP range "
            "(e.g. 192.168.1.100-120), or path to a text/CSV file with "
            "one target per line."
        ),
    )

    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--quick",
        dest="mode",
        action="store_const",
        const="quick",
        help=(
            "Skip credential cracking, vnish probe, and ssh-enabler "
            "probes. Faster but less thorough."
        ),
    )
    mode_group.add_argument(
        "--full",
        dest="mode",
        action="store_const",
        const="full",
        help="Full diagnostic pass (default).",
    )
    p.set_defaults(mode="full")

    p.add_argument(
        "--credentials",
        action="store_true",
        help=(
            "Run the password-recovery credential matrix even in quick mode."
        ),
    )
    p.add_argument(
        "--deep",
        action="store_true",
        help=(
            "Run the deep VNish probe (qualified EEPROM headers and config files). Slow; "
            "only meaningful against VNish firmware."
        ),
    )

    # Output format selection.
    fmt_group = p.add_mutually_exclusive_group()
    fmt_group.add_argument(
        "--json",
        dest="doctor_format",
        action="store_const",
        const="json",
        help="Emit JSON.",
    )
    fmt_group.add_argument(
        "--markdown",
        dest="doctor_format",
        action="store_const",
        const="markdown",
        help="Emit Markdown.",
    )
    fmt_group.add_argument(
        "--rich",
        dest="doctor_format",
        action="store_const",
        const="rich",
        help="Emit Rich console output (default).",
    )
    p.set_defaults(doctor_format=None)

    p.add_argument(
        "--output",
        type=Path,
        default=None,
        help=(
            "Write the report to PATH. Markdown or JSON is inferred from "
            "the extension when --markdown/--json is not set."
        ),
    )
    p.add_argument(
        "--concurrency",
        type=int,
        default=5,
        help="Max parallel targets when running against many hosts (default 5).",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="Per-SSH-command timeout in seconds (default 20).",
    )
    from dcent_toolbox.core.dashboard_tls import normalize_pin
    p.add_argument("--tls-pin", type=normalize_pin, default=None,
                   help="Expected dashboard certificate SHA-256 from the miner console (one target only)")
    p.set_defaults(func=run)


def _expand_targets(specs: list[str]) -> list[str]:
    """Resolve a mix of single IPs / CIDR / range / file-path inputs."""
    out: list[str] = []
    seen: set[str] = set()
    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        # File input — treat every non-blank line as a target.
        p = Path(spec)
        if (
            (p.suffix.lower() in (".txt", ".csv", ".list") or p.is_file())
            and p.is_file()
        ):
            for line in p.read_text(encoding="utf-8-sig").splitlines():
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                # tolerate "ip,whatever" CSVs
                ip = line.split(",", 1)[0].strip()
                if ip and ip not in seen:
                    seen.add(ip)
                    out.append(ip)
            continue
        # Otherwise feed the network parser (handles single IPs,
        # CIDR, and ranges).
        try:
            ips = list(parse_network(spec))
        except Exception:
            ips = [spec]
        if not ips:
            ips = [spec]
        for ip in ips:
            if ip and ip not in seen:
                seen.add(ip)
                out.append(ip)
    return out


def _infer_format(args: argparse.Namespace) -> str:
    """Decide which renderer to use. Explicit flag > --output extension >
    rich default."""
    explicit = getattr(args, "doctor_format", None)
    if explicit:
        return explicit
    # Honour --json / --csv from the global flags if user passed them.
    global_fmt = getattr(args, "output_format", "table")
    if global_fmt == "json":
        return "json"
    out = getattr(args, "output", None)
    if out is not None:
        suffix = Path(out).suffix.lower()
        if suffix in (".md", ".markdown"):
            return "markdown"
        if suffix == ".json":
            return "json"
    return "rich"


def _render(
    reports: list[DoctorReport],
    fmt: str,
    console: Console,
) -> str:
    """Render ``reports`` to a string in ``fmt``. For ``rich`` we
    print to the console and return an empty string."""
    if not reports:
        if fmt == "json":
            return "{\"reports\": []}"
        if fmt == "markdown":
            return "# dcent doctor — no targets resolved\n"
        console.print("[yellow]No targets resolved[/yellow]")
        return ""
    if fmt == "json":
        payload = render_json(reports if len(reports) > 1 else reports[0])
        return payload
    if fmt == "markdown":
        return render_markdown(reports if len(reports) > 1 else reports[0])
    # rich
    render_rich(reports if len(reports) > 1 else reports[0], console)
    return ""


def _exit_code(reports: list[DoctorReport]) -> int:
    """Fail-closed: blockers are 2; unverifiable mining-proof is 1."""
    return doctor_exit_code(reports)


def run(args: argparse.Namespace) -> None:
    console = Console()

    target_specs = list(getattr(args, "targets", []) or [])
    targets = _expand_targets(target_specs)
    if not targets:
        console.print("[red]No targets resolved[/red]")
        sys.exit(2)

    password: Optional[str] = getattr(args, "password", None)
    timeout = float(getattr(args, "timeout", 20.0))
    mode = getattr(args, "mode", "full") or "full"
    deep = bool(getattr(args, "deep", False))
    credentials = bool(getattr(args, "credentials", False))
    concurrency = int(getattr(args, "concurrency", 5) or 5)

    tls_pin = getattr(args, "tls_pin", None)
    if tls_pin is not None and len(targets) != 1:
        console.print("[red]A per-device TLS pin requires exactly one target[/red]")
        sys.exit(2)
    try:
        if len(targets) == 1:
            reports = [
                asyncio.run(
                    run_doctor(
                        targets[0],
                        mode=mode,
                        deep=deep,
                        credentials=credentials,
                        password=password,
                        timeout=timeout,
                        tls_pin=tls_pin,
                    )
                )
            ]
        else:
            reports = asyncio.run(
                run_doctor_batch(
                    targets,
                    mode=mode,
                    deep=deep,
                    credentials=credentials,
                    password=password,
                    timeout=timeout,
                    concurrency=concurrency,
                )
            )
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted[/yellow]")
        sys.exit(130)

    fmt = _infer_format(args)
    rendered = _render(reports, fmt, console)

    output_path: Optional[Path] = getattr(args, "output", None)
    if output_path is not None:
        # When writing to a file, always serialize — never the rich
        # ANSI stream — so honour explicit format, else infer from
        # extension, else default to markdown.
        write_fmt = fmt
        if write_fmt == "rich":
            suffix = output_path.suffix.lower()
            write_fmt = "json" if suffix == ".json" else "markdown"
            rendered = (
                render_json(reports if len(reports) > 1 else reports[0])
                if write_fmt == "json"
                else render_markdown(
                    reports if len(reports) > 1 else reports[0]
                )
            )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Report written to[/green] {output_path}")
    else:
        if fmt in ("json", "markdown") and rendered:
            print(rendered)

    sys.exit(_exit_code(reports))
