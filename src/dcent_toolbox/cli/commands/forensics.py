# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent forensics`` — checked expert system over the reverse-engineering corpus.

Subcommands
-----------
* ``forensics anomaly <ip>`` — gather state via ``dcent doctor`` then
  run the rule catalogue against it. Severity-ranked findings +
  remediation. READ-only.
* ``forensics rules list`` — show the registered rule catalogue (Rich
  table / Markdown / JSON).

The reverse-engineering corpus encoded as a checked expert system:
hundreds of byte-exact hardware and firmware facts, blocker classes,
and known security findings.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.forensics import (
    AnomalyFinding,
    AnomalyReport,
    ForensicsRule,
    SCHEMA_VERSION,
    Severity,
    evaluate,
    load_rules,
)
from dcent_toolbox.core.forensics.engine import SEVERITY_STYLES


_FORMATS = ("rich", "json", "markdown")


def _resolve_format(args: argparse.Namespace, *, default: str = "rich") -> str:
    """Reconcile the local ``--format`` with the global ``--json``.

    The global ``--json`` flag (dest ``output_format``) must win over the
    command-local ``--format`` default so ``dcent forensics anomaly <ip>
    --json`` is not a silent no-op. ``--csv`` is handled separately by
    :func:`_reject_global_csv` because forensics output is not tabular.
    When no global format flag is set (default ``table``), the local
    ``--format`` is authoritative.
    """
    if getattr(args, "output_format", "table") == "json":
        return "json"
    return getattr(args, "format", default) or default


def _reject_global_csv(args: argparse.Namespace, console: Console) -> None:
    """Fail closed on a global ``--csv``: forensics output is not tabular.

    Honors the "never a silent table" contract — a ``--csv`` request that
    can't be satisfied is a documented error, not a fall-through to Rich.
    """
    if getattr(args, "output_format", "table") == "csv":
        console.print(
            "[red]ERROR:[/red] `dcent forensics` does not support --csv "
            "output (its result is not tabular). Use --json, --format "
            "markdown, or the default rich format."
        )
        sys.exit(2)


# ---------------------------------------------------------------------------
# argparse registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """argparse register hook — wired in by ``cli/commands/__init__.py``."""
    p = subparsers.add_parser(
        "forensics",
        help=(
            "Checked expert system over the reverse-engineering corpus "
            "(anomaly detection + rule catalog)"
        ),
        description=(
            "Run the DCENT_Toolbox forensics expert system against a target "
            "or inspect the rule catalogue. The corpus encodes hundreds of "
            "byte-exact hardware/firmware facts + blocker classes + known "
            "security findings from the reverse-engineering corpus."
        ),
    )
    sp = p.add_subparsers(dest="forensics_cmd", required=True)
    _register_anomaly(sp)
    _register_rules(sp)
    p.set_defaults(func=_dispatch)


def _register_anomaly(sp: argparse._SubParsersAction) -> None:
    pa = sp.add_parser(
        "anomaly",
        help="Run the expert system against a target (read-only post-doctor pass)",
        description=(
            "Run the forensics expert system against an already-gathered "
            "doctor report (preferred) or against a live target by piggybacking "
            "on `dcent doctor`. Emits severity-ranked findings + remediation. "
            "READ-only — never mutates the target."
        ),
    )
    pa.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target IP / hostname. Omit when --doctor-report or --state is supplied.",
    )

    src_group = pa.add_mutually_exclusive_group()
    src_group.add_argument(
        "--doctor-report",
        type=Path,
        default=None,
        help=(
            "Path to a JSON file emitted by `dcent doctor --json`. "
            "When given, the engine runs against the cached report instead "
            "of calling doctor live."
        ),
    )
    src_group.add_argument(
        "--state",
        type=Path,
        default=None,
        help=(
            "Path to a JSON state file (advanced — engineering hook). "
            "The engine flattens DoctorReport-shaped JSON when present."
        ),
    )

    pa.add_argument(
        "--format",
        choices=_FORMATS,
        default="rich",
        help="Output format (default: rich).",
    )
    pa.add_argument(
        "--min-severity",
        choices=[s.value for s in Severity],
        default=None,
        help="Drop findings below this severity floor.",
    )
    pa.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the report to this path (Markdown/JSON inferred from extension).",
    )
    # Doctor live-run knobs (only used when no cached report is provided).
    pa.add_argument(
        "--quick",
        action="store_true",
        help="When running doctor live: skip credential cracking + vnish probe.",
    )
    pa.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="Per-SSH-command timeout in seconds (live doctor, default 20).",
    )
    pa.add_argument(
        "--include-env",
        action="store_true",
        help=(
            "Inject the current process env (DCENT_* gates only) into the "
            "state. By default the engine sees env={} so the run stays "
            "deterministic and reproducible."
        ),
    )
    pa.set_defaults(forensics_cmd="anomaly")


def _register_rules(sp: argparse._SubParsersAction) -> None:
    pr = sp.add_parser(
        "rules",
        help="Inspect the bundled rule catalogue",
    )
    rsub = pr.add_subparsers(dest="rules_cmd", required=True)
    pl = rsub.add_parser("list", help="List every registered rule")
    pl.add_argument(
        "--format",
        choices=_FORMATS,
        default="rich",
        help="Output format (default: rich).",
    )
    pl.add_argument(
        "--severity",
        choices=[s.value for s in Severity],
        default=None,
        help="Filter to rules at this severity.",
    )
    pl.add_argument(
        "--wave",
        default=None,
        help="Filter to rules carrying this wave tag (substring match).",
    )
    pl.set_defaults(forensics_cmd="rules", rules_cmd="list")


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


def _dispatch(args: argparse.Namespace) -> None:
    cmd = getattr(args, "forensics_cmd", None)
    if cmd == "anomaly":
        _run_anomaly(args)
        return
    if cmd == "rules":
        _run_rules(args)
        return
    Console().print("[red]Unknown forensics subcommand[/red]")
    sys.exit(2)


# ---------------------------------------------------------------------------
# `forensics anomaly`
# ---------------------------------------------------------------------------


def _load_state_file(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"could not parse JSON at {path}: {exc}") from exc


def _run_anomaly(args: argparse.Namespace) -> None:
    console = Console()
    _reject_global_csv(args, console)
    target = getattr(args, "target", None)
    report_path: Optional[Path] = getattr(args, "doctor_report", None)
    state_path: Optional[Path] = getattr(args, "state", None)
    fmt = _resolve_format(args)
    min_severity = getattr(args, "min_severity", None)
    min_sev_enum = Severity.normalize(min_severity) if min_severity else None

    state: Any = None

    if report_path is not None:
        try:
            state = _load_state_file(report_path)
        except Exception as exc:
            console.print(f"[red]Could not load doctor report:[/red] {exc}")
            sys.exit(2)
        if not target and isinstance(state, dict):
            target = state.get("target_ip") or target
    elif state_path is not None:
        try:
            state = _load_state_file(state_path)
        except Exception as exc:
            console.print(f"[red]Could not load state file:[/red] {exc}")
            sys.exit(2)
        if not target and isinstance(state, dict):
            target = state.get("target_ip") or state.get("target") or target
    else:
        if not target:
            console.print(
                "[red]No target given.[/red] Provide an IP, "
                "--doctor-report <path>, or --state <path>."
            )
            sys.exit(2)
        state = _gather_via_doctor(
            target,
            quick=bool(getattr(args, "quick", False)),
            timeout=float(getattr(args, "timeout", 20.0)),
        )
        if state is None:
            # _gather_via_doctor already printed.
            sys.exit(2)

    # Optionally inject env gates.
    if getattr(args, "include_env", False):
        env_gates = {
            k: v for k, v in os.environ.items() if k.startswith("DCENT_")
        }
        if isinstance(state, dict):
            state.setdefault("env", {})
            try:
                state["env"].update(env_gates)
            except Exception:
                state["env"] = env_gates

    try:
        rules = load_rules()
    except Exception as exc:
        console.print(f"[red]Could not load rules.yaml:[/red] {exc}")
        sys.exit(2)

    report = evaluate(
        state,
        rules=rules,
        target=target or "",
        min_severity=min_sev_enum,
    )

    rendered = _render_report(report, fmt, console)

    output_path: Optional[Path] = getattr(args, "output", None)
    if output_path is not None:
        write_fmt = fmt
        if write_fmt == "rich":
            suffix = output_path.suffix.lower()
            write_fmt = "json" if suffix == ".json" else "markdown"
            rendered = (
                _render_json(report)
                if write_fmt == "json"
                else _render_markdown(report)
            )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered, encoding="utf-8")
        console.print(f"[green]Forensics report written to[/green] {output_path}")
    elif fmt in ("json", "markdown") and rendered:
        sys.stdout.write(rendered)
        if not rendered.endswith("\n"):
            sys.stdout.write("\n")

    sys.exit(_exit_code(report))


def _gather_via_doctor(target: str, *, quick: bool, timeout: float) -> Any:
    """Run `dcent doctor` against ``target`` and return the dict shape
    of its report. Never raises — prints + returns None on failure."""
    console = Console()
    try:
        from dcent_toolbox.core.doctor import run_doctor
    except Exception as exc:  # pragma: no cover
        console.print(f"[red]Could not import doctor:[/red] {exc}")
        return None

    try:
        doctor_report = asyncio.run(
            run_doctor(
                target,
                mode="quick" if quick else "full",
                timeout=timeout,
            )
        )
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted[/yellow]")
        return None
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]doctor raised:[/red] {type(exc).__name__}: {exc}")
        # Return None so _run_anomaly exits with code 2 rather than silently
        # producing a clean "no anomalies" report against an unreachable target.
        return None
    try:
        return doctor_report.to_dict()
    except Exception:
        return doctor_report


def _exit_code(report: AnomalyReport) -> int:
    # 0 on no findings; 2 on any critical; 1 otherwise.
    for f in report.findings:
        if f.severity == Severity.CRITICAL:
            return 2
    if report.findings:
        return 1
    return 0


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------


def _render_report(report: AnomalyReport, fmt: str, console: Console) -> str:
    if fmt == "json":
        return _render_json(report)
    if fmt == "markdown":
        return _render_markdown(report)
    _render_rich(report, console)
    return ""


def _render_json(report: AnomalyReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def _render_markdown(report: AnomalyReport) -> str:
    out: list[str] = []
    out.append(f"# dcent forensics anomaly — {report.target or '(no target)'}")
    out.append("")
    out.append(f"- schema_version: {report.schema_version}")
    out.append(f"- timestamp: {report.timestamp}")
    out.append(f"- rules evaluated: {report.rule_count}")
    counts = report.severity_counts
    out.append(
        "- severity counts: "
        + ", ".join(f"{k}={counts[k]}" for k in counts)
    )
    if report.engine_errors:
        out.append("")
        out.append("## Engine errors")
        for e in report.engine_errors:
            out.append(f"- `{e}`")
    if not report.findings:
        out.append("")
        out.append("**No anomalies fired.**")
        return "\n".join(out) + "\n"
    out.append("")
    out.append("## Findings")
    for f in report.findings:
        out.append("")
        out.append(f"### {f.severity.value.upper()} · {f.title}")
        out.append(f"- rule_id: `{f.rule_id}`")
        out.append(f"- wave: {f.wave or '—'}")
        if f.matched_paths:
            out.append(f"- matched_paths: {', '.join(f.matched_paths)}")
        out.append(f"- **finding**: {f.finding}")
        if f.remediation:
            out.append(f"- **remediation**: {f.remediation}")
        if f.references:
            refs = ", ".join(f"`{r}`" for r in f.references)
            out.append(f"- references: {refs}")
    return "\n".join(out) + "\n"


def _render_rich(report: AnomalyReport, console: Console) -> None:
    header = (
        f"[bold]dcent forensics anomaly[/bold] · "
        f"target=[cyan]{report.target or '(no target)'}[/cyan] · "
        f"rules={report.rule_count} · "
        f"schema=v{report.schema_version}"
    )
    console.print(header)
    counts = report.severity_counts
    badges = []
    for sev in Severity:
        n = counts.get(sev.value, 0)
        if n == 0:
            continue
        style = SEVERITY_STYLES.get(sev, "")
        badges.append(f"[{style}]{n} {sev.value}[/{style}]")
    if badges:
        console.print(" · ".join(badges))

    if report.engine_errors:
        console.print("[red]Engine errors:[/red]")
        for e in report.engine_errors:
            console.print(f"  • {e}")

    if not report.findings:
        console.print("[green]No anomalies fired.[/green]")
        return

    table = Table(
        title=None,
        show_lines=False,
        expand=True,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Wave", no_wrap=True)
    table.add_column("Finding")
    for f in report.findings:
        style = SEVERITY_STYLES.get(f.severity, "")
        sev_cell = (
            f"[{style}]{f.severity.value}[/{style}]" if style else f.severity.value
        )
        table.add_row(
            sev_cell,
            f"[bold]{f.title}[/bold]\n[dim]{f.rule_id}[/dim]",
            f.wave or "—",
            f.finding,
        )
    console.print(table)

    console.print("\n[bold]Remediation:[/bold]")
    for f in report.findings:
        console.print(f"  [bold]{f.rule_id}[/bold] — {f.remediation}")
        if f.references:
            refs = ", ".join(f.references)
            console.print(f"    [dim]refs: {refs}[/dim]")


# ---------------------------------------------------------------------------
# `forensics rules list`
# ---------------------------------------------------------------------------


def _run_rules(args: argparse.Namespace) -> None:
    rules_cmd = getattr(args, "rules_cmd", None)
    console = Console()
    _reject_global_csv(args, console)
    if rules_cmd != "list":
        console.print("[red]Unknown rules subcommand[/red]")
        sys.exit(2)

    try:
        rules = load_rules()
    except Exception as exc:
        console.print(f"[red]Could not load rules.yaml:[/red] {exc}")
        sys.exit(2)

    sev_filter = getattr(args, "severity", None)
    wave_filter = getattr(args, "wave", None)
    if sev_filter:
        wanted = Severity.normalize(sev_filter)
        rules = [r for r in rules if r.severity == wanted]
    if wave_filter:
        s = str(wave_filter).lower()
        rules = [r for r in rules if s in (r.wave or "").lower()]

    fmt = _resolve_format(args)
    if fmt == "json":
        payload = {
            "schema_version": SCHEMA_VERSION,
            "rule_count": len(rules),
            "rules": [r.to_dict() for r in rules],
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        sys.exit(0)
    if fmt == "markdown":
        out: list[str] = [f"# dcent forensics rules (schema v{SCHEMA_VERSION})", ""]
        out.append(f"Total: **{len(rules)}** rules.")
        out.append("")
        out.append("| Severity | ID | Wave | Title |")
        out.append("| --- | --- | --- | --- |")
        for r in rules:
            title = (r.title or "").replace("|", "\\|")
            out.append(
                f"| {r.severity.value} | `{r.id}` | {r.wave or '—'} | {title} |"
            )
        sys.stdout.write("\n".join(out) + "\n")
        sys.exit(0)

    # Rich
    table = Table(
        title=f"dcent forensics rules (schema v{SCHEMA_VERSION}, {len(rules)} loaded)",
        show_lines=False,
    )
    table.add_column("Severity", no_wrap=True)
    table.add_column("ID", no_wrap=True)
    table.add_column("Wave", no_wrap=True)
    table.add_column("Title")
    for r in rules:
        style = SEVERITY_STYLES.get(r.severity, "")
        sev_cell = (
            f"[{style}]{r.severity.value}[/{style}]" if style else r.severity.value
        )
        table.add_row(sev_cell, r.id, r.wave or "—", r.title)
    console.print(table)
    sys.exit(0)


# ---------------------------------------------------------------------------
# argparse-style top-level dispatch (no separate run hook — argparse
# routes via ``forensics_cmd`` set in the subparser defaults).
# ---------------------------------------------------------------------------


def run(args: argparse.Namespace) -> None:  # pragma: no cover — argparse wires _dispatch
    _dispatch(args)
