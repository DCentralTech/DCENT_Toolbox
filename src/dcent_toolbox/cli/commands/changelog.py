# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""changelog command - show firmware release notes.

Loads from one of three sources:
1. Local CHANGELOG.md (--changelog-path)
2. GitHub releases API (network)
3. Bundled fallback (in-tree)

Reports the source actually used so automation knows whether the
returned data is local-attested, network-observed, or stale-bundled.

States:
- entries_loaded — at least one matching entry returned.
- no_entries_match_filter — source loaded but no entries matched
  --version / --since.
- no_source_available — every source returned empty.

Proof scope:
- local_artifact_only — loaded from --changelog-path file.
- network_observed — loaded from GitHub releases API.
- local_reference_only — loaded from in-tree bundled fallback.
- local_reference_missing — no source available.

Note: bundled fallback may be stale relative to the actual firmware
version installed on a miner; automation should prefer
`network_observed` or `local_artifact_only` for current truth.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.panel import Panel

from dcent_toolbox.core.versions import (
    VersionEntry,
    compare_versions,
    get_github_release_notes,
    parse_changelog,
)


# Bundled changelog data — updated with each toolbox release.
# Serves as fallback when no CHANGELOG.md or GitHub access is available.
BUNDLED_CHANGELOG: list[dict] = [
    {
        "version": "v0.2.1",
        "date": "2026-03-19",
        "changes": {
            "Fixed": [
                "Share validation - correct midstate byte order for pool acceptance",
                "ASIC frequency ramp-up timing for stable hashing",
            ],
            "Changed": [
                "Default pool to public-pool.io for solo mining",
            ],
        },
    },
    {
        "version": "v0.2.0",
        "date": "2026-03-18",
        "changes": {
            "Added": [
                "Initial DCENT_axe firmware - clean-room Rust rewrite",
                "BM1366 ASIC driver with full register control",
                "Web dashboard with real-time hashrate display",
                "OTA firmware update support",
                "WiFi configuration via captive portal",
            ],
        },
    },
]


CHANGELOG_STATE_ENTRIES_LOADED = "entries_loaded"
CHANGELOG_STATE_NO_ENTRIES_MATCH_FILTER = "no_entries_match_filter"
CHANGELOG_STATE_NO_SOURCE_AVAILABLE = "no_source_available"

CHANGELOG_PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
CHANGELOG_PROOF_NETWORK_OBSERVED = "network_observed"
CHANGELOG_PROOF_LOCAL_REFERENCE_ONLY = "local_reference_only"
CHANGELOG_PROOF_LOCAL_REFERENCE_MISSING = "local_reference_missing"

SOURCE_LOCAL_FILE = "local_file"
SOURCE_GITHUB = "github"
SOURCE_BUNDLED = "bundled"
SOURCE_NONE = "none"

CHANGELOG_OBSERVATION_CAVEAT_BUNDLED = (
    "bundled changelog reflects what the toolbox shipped with; the actual "
    "firmware on a miner may have moved past it"
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "changelog",
        help="Show firmware changelog / release notes",
        description=(
            "Load changelog from local file, GitHub, or bundled fallback. "
            "Reports the source actually used as `source` (local_file / "
            "github / bundled / none) and a matching proof_scope so "
            "automation can decide whether the data is current truth or a "
            "stale local reference."
        ),
    )
    p.add_argument(
        "--version", default=None, metavar="VERSION",
        help="Show changes for a specific version (e.g. v0.2.1)",
    )
    p.add_argument(
        "--all", action="store_true", dest="show_all",
        help="Show all versions",
    )
    p.add_argument(
        "--since", default=None, metavar="VERSION",
        help="Show all changes since a version (exclusive)",
    )
    p.add_argument(
        "--changelog-path", default=None, metavar="PATH",
        help="Path to a CHANGELOG.md file",
    )
    p.add_argument(
        "--brief", action="store_true",
        help="One-line-per-version summary",
    )
    p.set_defaults(func=run)


def _proof_scope_for_source(source: str) -> str:
    if source == SOURCE_LOCAL_FILE:
        return CHANGELOG_PROOF_LOCAL_ARTIFACT_ONLY
    if source == SOURCE_GITHUB:
        return CHANGELOG_PROOF_NETWORK_OBSERVED
    if source == SOURCE_BUNDLED:
        return CHANGELOG_PROOF_LOCAL_REFERENCE_ONLY
    return CHANGELOG_PROOF_LOCAL_REFERENCE_MISSING


def _print_envelope(
    console: Console,
    *,
    fmt: str,
    state: str,
    source: str,
    entries: list[VersionEntry],
    detail: str,
    brief: bool,
    extra: dict | None = None,
) -> None:
    proof_scope = _proof_scope_for_source(source)
    if fmt == "json":
        envelope = {
            "changelog_state": state,
            "proof_scope": proof_scope,
            "source": source,
            "entry_count": len(entries),
            "detail": detail,
            "entries": [e.to_dict() for e in entries],
        }
        if extra:
            envelope.update(extra)
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(
            out,
            fieldnames=["version", "date", "is_breaking", "summary", "source", "proof_scope"],
        )
        writer.writeheader()
        for e in entries:
            writer.writerow({
                "version": e.version,
                "date": e.date,
                "is_breaking": e.is_breaking,
                "summary": e.summary,
                "source": source,
                "proof_scope": proof_scope,
            })
        print(out.getvalue().rstrip())
        return
    # Table mode
    if state == CHANGELOG_STATE_NO_SOURCE_AVAILABLE:
        console.print("[yellow]No changelog data available.[/yellow]")
        console.print(
            "[dim]Try: dcent changelog --changelog-path /path/to/CHANGELOG.md[/dim]"
        )
        return
    if state == CHANGELOG_STATE_NO_ENTRIES_MATCH_FILTER:
        console.print(f"[yellow]{detail}[/yellow]")
        return
    if brief:
        _print_brief(console, entries)
    else:
        _print_full(console, entries)


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")

    entries, source = asyncio.run(_load_changelog(
        changelog_path=args.changelog_path,
        target_version=args.version,
    ))

    if not entries:
        _print_envelope(
            console,
            fmt=fmt,
            state=CHANGELOG_STATE_NO_SOURCE_AVAILABLE,
            source=SOURCE_NONE,
            entries=[],
            detail=(
                "No changelog data available from any source. "
                "Try --changelog-path /path/to/CHANGELOG.md."
            ),
            brief=args.brief,
        )
        return

    # Filter by version / since (preserved from previous behavior)
    filter_detail = ""
    if args.version:
        target = args.version if args.version.startswith("v") else f"v{args.version}"
        entries = [e for e in entries if e.version == target]
        if not entries:
            filter_detail = f"No changelog entry found for {target}"
    elif args.since:
        since = args.since if args.since.startswith("v") else f"v{args.since}"
        try:
            compare_versions(since, since)
        except ValueError:
            entries = []
            filter_detail = f"Invalid --since version: {since}"
        else:
            filtered = []
            for entry in entries:
                try:
                    if compare_versions(entry.version, since) > 0:
                        filtered.append(entry)
                except ValueError:
                    continue
            entries = filtered
            if not entries:
                filter_detail = f"No versions found after {since}"
    elif not args.show_all:
        # Default: show only the latest version
        entries = entries[:1]

    if not entries:
        _print_envelope(
            console,
            fmt=fmt,
            state=CHANGELOG_STATE_NO_ENTRIES_MATCH_FILTER,
            source=source,
            entries=[],
            detail=filter_detail,
            brief=args.brief,
        )
        return

    proof_scope = _proof_scope_for_source(source)
    detail = f"Loaded {len(entries)} entry(ies) from {source}"
    if source == SOURCE_BUNDLED:
        detail += f". Caveat: {CHANGELOG_OBSERVATION_CAVEAT_BUNDLED}."
    else:
        detail += "."
    _print_envelope(
        console,
        fmt=fmt,
        state=CHANGELOG_STATE_ENTRIES_LOADED,
        source=source,
        entries=entries,
        detail=detail,
        brief=args.brief,
    )


async def _load_changelog(
    changelog_path: str | None = None,
    target_version: str | None = None,
) -> tuple[list[VersionEntry], str]:
    """Load changelog entries from available sources, returning (entries, source).

    Priority:
    1. Local CHANGELOG.md file (--changelog-path)
    2. GitHub releases API
    3. Bundled changelog data
    """
    # 1. Local file
    if changelog_path:
        try:
            entries = parse_changelog(changelog_path)
        except Exception:
            entries = []
        if entries:
            return entries, SOURCE_LOCAL_FILE

    # 2. GitHub releases
    try:
        entries = await get_github_release_notes(version=target_version)
        if entries:
            return entries, SOURCE_GITHUB
    except Exception:
        pass

    # 3. Bundled fallback
    bundled = [
        VersionEntry(
            version=d["version"],
            date=d.get("date", ""),
            changes=d.get("changes", {}),
        )
        for d in BUNDLED_CHANGELOG
    ]
    if bundled:
        return bundled, SOURCE_BUNDLED
    return [], SOURCE_NONE


def _print_brief(console: Console, entries: list[VersionEntry]) -> None:
    for entry in entries:
        date_str = f" ({entry.date})" if entry.date else ""
        console.print(
            f"  [bold cyan]{entry.version}[/bold cyan]{date_str}"
            f" - {entry.summary}"
        )


def _print_full(console: Console, entries: list[VersionEntry]) -> None:
    CATEGORY_STYLES = {
        "Added": "green",
        "Changed": "yellow",
        "Fixed": "blue",
        "Removed": "red",
        "Breaking": "bold red",
        "Security": "bold magenta",
        "Deprecated": "dim yellow",
    }

    for i, entry in enumerate(entries):
        header = f"{entry.version}"
        if entry.date:
            header += f"  ({entry.date})"

        border = "red" if entry.is_breaking else "cyan"
        title_extra = " [bold red]BREAKING[/bold red]" if entry.is_breaking else ""

        lines: list[str] = []
        if not entry.changes:
            lines.append("[dim]No detailed changes recorded.[/dim]")
        else:
            for category, items in entry.changes.items():
                style = CATEGORY_STYLES.get(category, "white")
                lines.append(f"[bold {style}]{category}[/bold {style}]")
                for item in items:
                    prefix = "[bold red]![/bold red] " if category == "Breaking" else ""
                    lines.append(f"  - {prefix}{item}")
                lines.append("")

        body = "\n".join(lines).rstrip()
        console.print(Panel(
            body,
            title=f"[bold]{header}[/bold]{title_extra}",
            border_style=border,
            padding=(0, 1),
        ))

        if i < len(entries) - 1:
            console.print()
