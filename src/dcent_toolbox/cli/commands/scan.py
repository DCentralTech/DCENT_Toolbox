# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""scan command - discover miners on the network.

Read-only network scan: probes a CIDR range or list of IPs for
mining-relevant ports (22, 80, 4028) and optionally fingerprints
firmware via HTTP. Reports a top-level scan_state plus a per-target
row with its own proof_scope.

Top-level scan states:
- dry_run_ready — `--dry-run/--plan` only.
- scan_completed — scan ran (even with zero miners found).
- scan_failed — scan raised an exception.

Per-target proof scopes (only present when miners were found):
- target_observed_firmware_detected — port-open + firmware fingerprint
  matched.
- target_observed_firmware_unknown — port-open but no firmware
  signature matched.
- target_observed_ports_only — `--no-identify` mode; only ports were
  probed, no firmware fingerprint attempted.

Note: scan results reflect the moment of probe. Hosts can come and go;
a re-scan may discover or miss different miners.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import logging

from rich.console import Console

from dcent_toolbox.core.lan_discovery import (
    discover_without_cidr,
    presence_probe_targets,
    probe_presence,
)
from dcent_toolbox.core.scanner import scan_hosts, scan_network
from dcent_toolbox.cli.common import print_doctor_next_step
from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.cli.output import format_miners_table
from dcent_toolbox.core.miner import FirmwareType
from dcent_toolbox.utils.network import local_default_cidr
from dcent_toolbox.integrations.asic_rs import (
    ASIC_RS_NOT_INTEGRATED_MESSAGE,
    is_asic_rs_available,
    scan_with_asic_rs,
)

log = logging.getLogger(__name__)


SCAN_STATE_DRY_RUN_READY = "dry_run_ready"
SCAN_STATE_COMPLETED = "scan_completed"
SCAN_STATE_FAILED = "scan_failed"

SCAN_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
SCAN_PROOF_NETWORK_OBSERVED = "network_observed"
SCAN_PROOF_NETWORK_UNREACHABLE = "network_unreachable"

PER_TARGET_PROOF_FIRMWARE_DETECTED = "target_observed_firmware_detected"
PER_TARGET_PROOF_FIRMWARE_UNKNOWN = "target_observed_firmware_unknown"
PER_TARGET_PROOF_PORTS_ONLY = "target_observed_ports_only"

SCAN_OBSERVATION_CAVEAT = (
    "scan results reflect the moment of probe; hosts can come and go, and "
    "a re-scan may discover or miss different miners"
)

_FIELDNAMES = (
    "ip",
    "make",
    "model",
    "firmware",
    "firmware_version",
    "proof_scope",
    "ports_open",
    "hostname",
    "mac",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "scan",
        help="Discover miners on the network",
        description=(
            "Read-only network scan over a CIDR/range. Reports a top-level "
            "scan_state (dry_run_ready / scan_completed / scan_failed), "
            "top-level proof_scope (not_target_contacted / network_observed / "
            "network_unreachable), per-target proof scope distinguishing "
            "firmware_detected vs firmware_unknown vs ports_only "
            "(--no-identify), and an honest moment-of-probe caveat in the "
            "detail string."
        ),
    )
    p.add_argument(
        "--range", "-r", default=None,
        help=(
            "Network range: CIDR, range, or single IP "
            "(default: this machine's local /24, not a hardcoded 192.168.1.0/24)"
        ),
    )
    p.add_argument(
        "--timeout", type=float, default=1.0,
        help="Timeout per port in seconds (default: 1.0)",
    )
    p.add_argument(
        "--concurrency", type=int, default=50,
        help="Max concurrent scans (default: 50)",
    )
    p.add_argument(
        "--no-identify", action="store_true",
        help="Skip HTTP firmware identification (faster scan)",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show scan plan only; do not contact the network",
    )
    p.add_argument(
        "--capabilities",
        action="store_true",
        help=(
            "Attach a fail-closed capability profile to each JSON result. "
            "A marketing model name is never treated as a unique control board."
        ),
    )
    p.add_argument(
        "--no-arp",
        action="store_true",
        help="Do not read the local ARP/neighbour cache (CIDR-only).",
    )
    p.add_argument(
        "--neighbors",
        action="store_true",
        help=(
            "Scan ARP/UDP neighbours only — no CIDR required. "
            "MAC/model hints are not a control-board identity."
        ),
    )
    p.add_argument(
        "--from-arp",
        metavar="PATH",
        default=None,
        help=(
            "Replay a captured `arp -a` / `ip neigh` listing. Neighbour "
            "discover only; MAC vendor hints are not a control board. "
            "No miner contact when used with --plan."
        ),
    )
    p.add_argument(
        "--listen",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="Listen for UDP IP-report broadcasts this many seconds (default: 0).",
    )
    p.add_argument(
        "--use-asic-rs",
        action="store_true",
        help=(
            "Use the asic-rs Rust bindings as the primary scanner (400+ "
            "miner models). Falls back to the built-in scanner if "
            "asic-rs-py isn't installed (install from the source checkout with "
            "`pip install -e \".[asic-rs]\"`). pyasic is DEPRECATED "
            "and is NOT a fallback."
        ),
    )
    p.set_defaults(func=run)


def resolve_scan_range(range_spec: str | None) -> str:
    """Resolve the scan range. Empty/None → local /24, never a guessed foreign subnet."""

    value = (range_spec or "").strip()
    if value:
        return value
    return local_default_cidr()


def _capability_payload(miner) -> dict:
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_miner,
    )

    return build_capability_profile(observations_from_miner(miner)).to_dict()


def _per_target_proof_scope(miner, identify: bool) -> str:
    if not identify:
        return PER_TARGET_PROOF_PORTS_ONLY
    if miner.firmware == FirmwareType.UNKNOWN:
        return PER_TARGET_PROOF_FIRMWARE_UNKNOWN
    return PER_TARGET_PROOF_FIRMWARE_DETECTED


def _scan_row(miner, identify: bool) -> dict[str, object]:
    return {
        "ip": miner.ip,
        "make": miner.make.value if miner.make else "",
        "model": miner.model or "",
        "firmware": miner.firmware.value if miner.firmware else "",
        "firmware_version": miner.firmware_version or "",
        "proof_scope": _per_target_proof_scope(miner, identify),
        "ports_open": ";".join(str(p) for p in miner.ports_open),
        "hostname": miner.hostname or "",
        "mac": miner.mac or "",
    }


def _print_scan_envelope(
    console: Console,
    *,
    fmt: str,
    scan_state: str,
    proof_scope: str,
    range_spec: str,
    miners: list,
    identify: bool,
    detail: str,
    error: str = "",
    include_capabilities: bool = False,
    discovery: dict | None = None,
) -> None:
    rows = [_scan_row(m, identify) for m in miners]
    if fmt == "json":
        results = []
        for row, miner in zip(rows, miners):
            payload = {**row, "miner": miner.to_dict()}
            if include_capabilities:
                payload["capability"] = _capability_payload(miner)
            results.append(payload)
        envelope = {
            "scan_state": scan_state,
            "proof_scope": proof_scope,
            "range": range_spec,
            "miners_found": len(rows),
            "detail": detail,
            "results": results,
        }
        if discovery is not None:
            envelope["discovery"] = discovery
        if error:
            envelope["error"] = error
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    if scan_state == SCAN_STATE_FAILED:
        console.print(f"[red]Scan failed: {error or detail}[/red]")
        return
    if scan_state == SCAN_STATE_DRY_RUN_READY:
        console.print(f"[yellow]{scan_state}[/yellow] - {detail}")
        return
    if miners:
        format_miners_table(miners, console)
        # Discovery funnel: nudge toward the canonical first step.
        # Table-mode only — JSON/CSV envelopes stay clean.
        print_doctor_next_step(console, [m.ip for m in miners])
    else:
        console.print(
            "[yellow]No miners found on this range. What happened: the scan "
            "finished, but no device answered.[/yellow]"
        )
        console.print(
            "[yellow]→ What to try: make sure you scanned YOUR subnet "
            "(find it with `ip a` on Linux/macOS or `ipconfig` on Windows, "
            "then e.g. `dcent scan --range 192.168.1.0/24`); check the miner "
            "is powered on (fans spinning) and on the same network as this "
            "computer.[/yellow]"
        )
        hint = next_step_hint("scan", error_kind="no_miners_found")
        if hint:
            console.print(f"[dim]hint:[/dim] {hint}")


def run(args: argparse.Namespace) -> int:
    """Run the network scan.

    REL-10 exit contract (process exit code, envelope contents unchanged):
    - 0 — scan completed (INCLUDING a clean scan that found zero miners —
      that is success, not failure), or a ``--dry-run/--plan`` path.
    - 1 — the scan itself raised (SCAN_STATE_FAILED); the scan could not
      be performed, so ``dcent scan ... || alert`` must fire.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)
    raw_range = getattr(args, "range", None)
    range_was_set = bool((raw_range or "").strip())
    range_spec = resolve_scan_range(raw_range)
    identify = not args.no_identify
    use_asic_rs = getattr(args, "use_asic_rs", False)
    include_capabilities = bool(getattr(args, "capabilities", False))
    use_arp = not bool(getattr(args, "no_arp", False))
    listen_s = float(getattr(args, "listen", 0.0) or 0.0)
    arp_file = (getattr(args, "from_arp", None) or "").strip()
    arp_text: str | None = None
    if arp_file:
        from pathlib import Path

        try:
            arp_text = Path(arp_file).read_text(encoding="utf-8")
        except OSError as exc:
            _print_scan_envelope(
                console,
                fmt=fmt,
                scan_state=SCAN_STATE_FAILED,
                proof_scope=SCAN_PROOF_NETWORK_UNREACHABLE,
                range_spec=range_spec,
                miners=[],
                identify=identify,
                detail=f"Could not read --from-arp: {exc}",
                error=str(exc),
                include_capabilities=include_capabilities,
            )
            return 1
        use_arp = True
    discovery_payload: dict | None = None
    neighbour_ips: list[str] = []
    neighbors_only = bool(getattr(args, "neighbors", False)) or bool(arp_file)
    prefer_neighbors = (not range_was_set) or neighbors_only
    datagrams: list[tuple[str, bytes, int]] = []
    if listen_s > 0 and not dry_run:
        from dcent_toolbox.core.ip_reporter import IP_REPORT_PORT, listen_for_ip_reports

        for report in asyncio.run(listen_for_ip_reports(listen_s)):
            datagrams.append((report.ip, report.raw or b"", IP_REPORT_PORT))
    if (use_arp or datagrams) and prefer_neighbors:
        found = discover_without_cidr(
            arp_text=arp_text, read_arp=use_arp, datagrams=datagrams
        )
        discovery_payload = found.to_dict()
        neighbour_ips = list(found.ips())
        if neighbour_ips:
            range_spec = ",".join(neighbour_ips)
        elif neighbors_only:
            range_spec = "neighbors"

    if prefer_neighbors and not neighbour_ips and not range_was_set and use_arp:
        fallback_cidr = resolve_scan_range(None)
        if dry_run:
            range_spec = f"presence-probe:{fallback_cidr}"
            discovery_payload = {
                "candidates": [],
                "sources": ["presence-probe"],
                "cidr_required": False,
                "reason": (
                    "ARP is empty or stale. Would cheap-probe port 80, then "
                    "identify only responders — not a 6-port CIDR identify."
                ),
                "ips": [],
            }

    # When --use-asic-rs is set AND the bindings are available, use
    # asic-rs as the PRIMARY scanner (400+ models). Otherwise fall back
    # to the built-in scanner with a single explanatory log line.
    # pyasic is DEPRECATED and is intentionally NOT a fallback path.
    use_asic_rs_primary = use_asic_rs and is_asic_rs_available()
    if use_asic_rs and not use_asic_rs_primary:
        log.info("scan: %s", ASIC_RS_NOT_INTEGRATED_MESSAGE)

    if dry_run:
        _print_scan_envelope(
            console,
            fmt=fmt,
            scan_state=SCAN_STATE_DRY_RUN_READY,
            proof_scope=SCAN_PROOF_NOT_TARGET_CONTACTED,
            range_spec=range_spec,
            miners=[],
            identify=identify,
            detail=(
                f"Plan only; would scan {range_spec} for ports 22/80/4028 "
                f"(timeout={args.timeout}s, concurrency={args.concurrency}) "
                f"{'with' if identify else 'WITHOUT'} HTTP firmware identification. "
                f"No network contact. Caveat on execute: {SCAN_OBSERVATION_CAVEAT}."
                + (f" Would listen {listen_s}s for UDP IP-report." if listen_s > 0 else "")
            ),
            include_capabilities=include_capabilities,
            discovery=discovery_payload,
        )
        return 0

    try:
        if neighbour_ips:
            miners = asyncio.run(scan_hosts(
                neighbour_ips,
                timeout=args.timeout,
                concurrency=args.concurrency,
                identify=identify,
            ))
        elif prefer_neighbors and not range_was_set and use_arp:
            fallback_cidr = resolve_scan_range(None)
            hits = asyncio.run(
                probe_presence(list(presence_probe_targets(fallback_cidr)))
            )
            found = discover_without_cidr(
                arp_text="", read_arp=False, presence_hits=hits
            )
            discovery_payload = found.to_dict()
            neighbour_ips = list(found.ips())
            range_spec = (
                ",".join(neighbour_ips)
                if neighbour_ips
                else f"presence-probe:{fallback_cidr}"
            )
            miners = asyncio.run(scan_hosts(
                neighbour_ips,
                timeout=args.timeout,
                concurrency=args.concurrency,
                identify=identify,
            )) if neighbour_ips else []
        elif use_asic_rs_primary:
            # asic-rs path: covers 400+ miner models when bindings are
            # installed. Signature is mirror-aligned with scan_network
            # so the swap is mechanical. If asic-rs raises (network
            # issue, unsupported target shape, etc.) we fall back to
            # the built-in scanner rather than failing the whole scan.
            log.info(
                "scan: using asic-rs bindings (covers 400+ models)"
            )
            try:
                miners = scan_with_asic_rs(
                    range_spec,
                    timeout=args.timeout,
                    concurrency=args.concurrency,
                    identify=identify,
                )
            except NotImplementedError as e:
                # asic-rs imported but didn't expose an entry point we
                # recognise. Fall back to the built-in scanner.
                log.info("scan: asic-rs entry-point probe failed (%s); falling back", e)
                miners = asyncio.run(scan_network(
                    range_spec,
                    timeout=args.timeout,
                    concurrency=args.concurrency,
                    identify=identify,
                ))
        else:
            miners = asyncio.run(scan_network(
                range_spec,
                timeout=args.timeout,
                concurrency=args.concurrency,
                identify=identify,
            ))
    except Exception as e:
        _print_scan_envelope(
            console,
            fmt=fmt,
            scan_state=SCAN_STATE_FAILED,
            proof_scope=SCAN_PROOF_NETWORK_UNREACHABLE,
            range_spec=range_spec,
            miners=[],
            identify=identify,
            detail="Scan raised an exception",
            error=str(e),
            include_capabilities=include_capabilities,
            discovery=discovery_payload,
        )
        # The scan could not run — fail closed so `dcent scan ... || alert`
        # fires. The scan_failed envelope was already emitted above.
        return 1

    _print_scan_envelope(
        console,
        fmt=fmt,
        scan_state=SCAN_STATE_COMPLETED,
        proof_scope=SCAN_PROOF_NETWORK_OBSERVED,
        range_spec=range_spec,
        miners=miners,
        identify=identify,
        detail=(
            f"Scanned {range_spec} and found {len(miners)} miner(s) "
            f"{'with' if identify else 'without'} firmware identification. "
            f"Caveat: {SCAN_OBSERVATION_CAVEAT}."
        ),
        include_capabilities=include_capabilities,
        discovery=discovery_payload,
    )
    # Scan completed. Zero miners found is STILL a success (the scan ran
    # cleanly, the network just had no responding hosts) — exit 0.
    return 0
