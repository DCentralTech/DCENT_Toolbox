# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent stock-nand-writer` — the typed stock NAND maps, the /proc/mtd
matcher, the stage1 WRITER contract, and its nandsim REHEARSAL arms for
the two fully-decoded stock board families (XIL Zynq-7007 seven-partition,
BB AM335x twelve-partition dtb-pinned — the 2026-08-15 desk decodes).

Subcommands:

* ``contract``        — the typed writer contract for one family (ordered
  write set, commit point, atomicity model, verification, rollback, the
  typed 22322 foothold). Offline.
* ``match``           — mechanical verdict for a live ``/proc/mtd``
  capture against the decoded family map (fail-closed). Exit 0 only on a
  match verdict.
* ``plan``            — the plan-only writer ladder (layout gate →
  operator-gated access rail → backup proof → nandsim rehearsal →
  operator-gated capstone). Never contacts a miner, never authorizes a
  write.
* ``rehearse``        — arm A: execute the exact ordered write sequence
  on the offline simulated-NAND engine (erase-block granularity,
  erase-before-write physics, per-op readback verify, preserved checks,
  XIL marker check, optional rollback proof, power-loss fault injection
  at every op boundary). Pure simulation — no device, no network.
  ``--manifest`` drives the op lengths from a capsule-member manifest
  (``--payloads-dir`` additionally reuses the REAL member bytes,
  digest-verified first).
* ``emit-rehearsal``  — arm B: emit the lab POSIX sh script that runs the
  same sequence against a REAL nandsim device on a lab Linux host
  (fail-closed on non-nandsim devices, wrong erasesize, small geometry).
  With ``--manifest`` every member file is digest-pinned and refused
  before any erase. Emitted only — running it is operator-gated lab work.
* ``manifest``        — build/validate the sha256-pinned capsule-member
  manifest (the payload side the write steps name): ``--from-dir``
  hashes the real member files, ``--validate`` checks an existing
  manifest JSON fail-closed, ``--template`` emits the fill-in template
  the capsule builder starts from. Offline; authorizes nothing.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.stock_nand_writer_contract import (
    FAMILY_BB_AM335X,
    FAMILY_XIL_ZYNQ7007,
    VERDICT_LAYOUT_CAPTURE_INVALID,
    VERDICT_LAYOUT_MATCH,
    VERDICT_LAYOUT_MISMATCH,
    VERDICT_LAYOUT_MATCH_UNPINNED,
    build_stock_first_install_writer_plan,
    canonical_stock_family,
    match_stock_nand_map,
    stock_first_install_writer_contract,
)
from dcent_toolbox.core.stock_writer_manifest import (
    ManifestError,
    build_writer_manifest,
    emit_manifest_template,
    load_member_bytes,
    load_writer_manifest,
    rehearse_payload_provenance,
)
from dcent_toolbox.core.stock_writer_rehearsal import (
    CLASS_REHEARSAL_FAILED,
    emit_nandsim_rehearsal_script,
    rehearse_fault_sweep,
    rehearse_stock_writer,
)

_MATCH_COLORS = {
    VERDICT_LAYOUT_MATCH: "green",
    VERDICT_LAYOUT_MATCH_UNPINNED: "yellow",
    VERDICT_LAYOUT_MISMATCH: "red",
    VERDICT_LAYOUT_CAPTURE_INVALID: "red",
}

_STAGE_COLORS = {
    VERDICT_LAYOUT_MATCH: "green",
    VERDICT_LAYOUT_MATCH_UNPINNED: "yellow",
    VERDICT_LAYOUT_MISMATCH: "red",
    VERDICT_LAYOUT_CAPTURE_INVALID: "red",
    "capture_required": "yellow",
    "ready_for_operator_gate": "cyan",
    "ready_for_operator": "cyan",
    "offline_sim_ready_bench_gated": "cyan",
    "operator_gated_executor_not_built": "yellow",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "stock-nand-writer",
        help="Decoded stock NAND maps + /proc/mtd matcher + stage1 writer contract",
        description=(
            "The typed stock NAND maps for the two fully-decoded board "
            "families (XIL Zynq-7007: seven-partition single-slot with "
            "Bitmain's two-reboot staging+marker apply; BB AM335x: "
            "twelve-partition dtb-pinned with a live direct-write apply "
            "and no on-board fallback), a mechanical fail-closed "
            "/proc/mtd matcher, and the stage1 WRITER contract (ordered "
            "write set, commit point, atomicity, verification, rollback) "
            "the first-install capsule builders build against. "
            "Fail-closed and plan-only: no device contact, no write "
            "authorization."
        ),
        epilog=(
            "Examples:\n"
            "  dcent stock-nand-writer contract --family bb\n"
            "  dcent stock-nand-writer match --family bb --proc-mtd mtd.txt\n"
            "  dcent stock-nand-writer plan --family xil --proc-mtd mtd.txt\n"
            "  dcent stock-nand-writer rehearse --family bb --sweep \\\n"
            "      --rollback-proof\n"
            "  dcent stock-nand-writer manifest --family xil --from-dir \\\n"
            "      capsule/ > xil-manifest.json\n"
            "  dcent stock-nand-writer rehearse --family xil --manifest \\\n"
            "      xil-manifest.json --payloads-dir capsule/ --sweep\n"
            "  dcent stock-nand-writer emit-rehearsal --family xil \\\n"
            "      --nandsim-id 0x2c,0xdc,0x90,0x95 --manifest \\\n"
            "      xil-manifest.json > rehearse_xil.sh\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    contract = subs.add_parser(
        "contract",
        help="Print the typed stage1 writer contract for one family (offline)",
    )
    contract.add_argument(
        "--family",
        required=True,
        help=(
            f"{FAMILY_XIL_ZYNQ7007} (aliases xil, am2, am2-s19jpro-zynq) "
            f"or {FAMILY_BB_AM335X} (aliases bb, am3-bb, am3-bb-s19jpro)"
        ),
    )

    match = subs.add_parser(
        "match",
        help="Mechanical /proc/mtd capture verdict against the decoded map",
    )
    match.add_argument("--family", required=True, help="Family (as --family above)")
    match.add_argument(
        "--proc-mtd",
        required=True,
        metavar="PATH",
        help="Text file holding the live `cat /proc/mtd` capture",
    )

    plan = subs.add_parser(
        "plan",
        help="Plan-only writer ladder for one family",
    )
    plan.add_argument("--family", required=True, help="Family (as --family above)")
    plan.add_argument(
        "--proc-mtd",
        metavar="PATH",
        help="Optional /proc/mtd capture file to run the layout gate",
    )

    rehearse = subs.add_parser(
        "rehearse",
        help=(
            "Execute the writer sequence on the offline simulated-NAND "
            "engine (fault injection, rollback proof — pure simulation)"
        ),
        description=(
            "Arm A of the nandsim rehearsal: the exact ordered op program "
            "runs against a simulated bank with erase-block granularity, "
            "strict erase-before-write physics, per-op readback "
            "verification, mechanical preserved-partition checks, and the "
            "XIL marker-block check. --fault-after-ops injects a power "
            "loss after N ops (classified against the family's atomicity "
            "model); --sweep cuts at every op boundary; --rollback-proof "
            "restores the pristine stock snapshot and verifies byte "
            "equality. Pure simulation: no device, no network, no write "
            "authorization."
        ),
    )
    rehearse.add_argument("--family", required=True, help="Family (as --family above)")
    rehearse.add_argument(
        "--fault-after-ops",
        metavar="N",
        type=int,
        help="Simulate power loss after N ops (0 = before the first op)",
    )
    rehearse.add_argument(
        "--sweep",
        action="store_true",
        help="Run one power-loss cut at every op boundary and classify each",
    )
    rehearse.add_argument(
        "--rollback-proof",
        action="store_true",
        help="After the run, restore the pristine stock snapshot and verify it",
    )
    rehearse.add_argument(
        "--manifest",
        metavar="PATH",
        help=(
            "Capsule-member manifest JSON — its flash lengths drive the op "
            "program (validated fail-closed first)"
        ),
    )
    rehearse.add_argument(
        "--payloads-dir",
        metavar="DIR",
        help=(
            "Directory holding the real member files (requires --manifest; "
            "digests verified against the manifest pins, then the REAL "
            "bytes are written to the simulated bank)"
        ),
    )

    emit = subs.add_parser(
        "emit-rehearsal",
        help="Emit the lab nandsim rehearsal script (never executed here)",
        description=(
            "Arm B of the nandsim rehearsal: a POSIX sh script that runs "
            "the same ordered sequence against a REAL nandsim device on a "
            "lab Linux host. Fail-closed by construction (refuses "
            "non-nandsim devices, wrong erasesize, small geometry; backs "
            "the whole device up first and cmp-verifies every preserved "
            "span). With --manifest every member file is digest-pinned "
            "and refused before any erase. The script is emitted only — "
            "running it is operator-gated lab work, never miner hardware."
        ),
    )
    emit.add_argument("--family", required=True, help="Family (as --family above)")
    emit.add_argument(
        "--nandsim-id",
        required=True,
        metavar="IDS",
        help=(
            "nandsim id_bytes hint passed into the script comment, e.g. "
            "0x2c,0xda,0x90,0x95 (the script fail-closes on the resulting "
            "geometry, not the id string)"
        ),
    )
    emit.add_argument(
        "--manifest",
        metavar="PATH",
        help="Capsule-member manifest JSON — pins every member file digest",
    )
    emit.add_argument(
        "--output",
        metavar="PATH",
        help="Write the script here (default: stdout)",
    )

    manifest = subs.add_parser(
        "manifest",
        help="Build/validate the sha256-pinned capsule-member manifest",
        description=(
            "The payload side the writer contract's steps name: a "
            "sha256-pinned member table (digest, byte size, the "
            "erase-rounded on-flash length, the write targets, the "
            "per-family on-flash ceilings). --from-dir hashes the real "
            "capsule member files into a manifest; --validate checks an "
            "existing manifest JSON fail-closed (member set, rounding, "
            "ceilings, targets, self-digest); --template emits the "
            "fill-in skeleton. Offline: no device, no network, no write "
            "authorization."
        ),
    )
    manifest.add_argument("--family", required=True, help="Family (as --family above)")
    manifest.add_argument(
        "--from-dir",
        metavar="DIR",
        help="Hash the real member files in this directory into a manifest",
    )
    manifest.add_argument(
        "--validate",
        metavar="PATH",
        help="Validate an existing manifest JSON (fail-closed)",
    )
    manifest.add_argument(
        "--template",
        action="store_true",
        help="Emit the fill-in template (loading it fails until filled)",
    )
    manifest.add_argument(
        "--output",
        metavar="PATH",
        help="Write the JSON here (default: stdout)",
    )
    parser.set_defaults(func=run)


def _print_contract(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]Stock NAND writer contract[/bold] — family "
        f"{payload['family']} ({payload['soc']})"
    )
    console.print(f"  board targets: {', '.join(payload['board_targets'])}")
    console.print(f"  [red]closed by key:[/red] {payload['closed_by_key']}")
    console.print(f"  ssh posture: {payload['ssh_posture']}")
    console.print("  ordered write steps:")
    for step in payload["write_steps"]:
        console.print(
            f"    [cyan]{step['order']}.[/cyan] {step['target']} — {step['action']}"
        )
        console.print(f"       verify: {step['verify']}")
    console.print(f"  [yellow]commit point:[/yellow] {payload['commit_point']}")
    console.print(f"  atomicity: {payload['atomicity_model']}")
    console.print(f"  rollback: {payload['rollback']}")
    console.print(f"  verification: {payload['verification']}")
    console.print("  preserved:")
    for item in payload["preserved"]:
        console.print(f"    - {item}")
    console.print(f"  rehearsal: {payload['rehearsal']}")
    console.print(f"  manifest: {payload['manifest']}")
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"plan_only: {payload['plan_only']} | live executor: {payload['live_executor']}"
    )


def _print_match(report: dict[str, Any]) -> None:
    console = Console()
    color = _MATCH_COLORS.get(report["verdict"], "yellow")
    console.print(f"[{color}]Layout verdict: {report['verdict']}[/{color}]")
    console.print(f"  family: {report['family']}")
    for failure in report["failures"]:
        console.print(f"  [red]failure:[/red] {failure}")
    for note in report["unpinned"]:
        console.print(f"  [yellow]unpinned:[/yellow] {note}")
    table = Table(title="captured /proc/mtd")
    table.add_column("dev")
    table.add_column("size", justify="right")
    table.add_column("erasesize", justify="right")
    table.add_column("name")
    for entry in report["entries"]:
        table.add_row(
            f"mtd{entry['index']}",
            f"{entry['size']:#x}",
            f"{entry['erasesize']:#x}",
            entry["name"],
        )
    Console().print(table)


def _print_plan(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]Stock NAND writer plan[/bold] — family {payload['family']}"
    )
    if payload["layout"]:
        verdict = payload["layout"]["verdict"]
        color = _MATCH_COLORS.get(verdict, "yellow")
        console.print(f"  layout gate: [{color}]{verdict}[/{color}]")
    else:
        console.print("  layout gate: [yellow]capture_required[/yellow]")
    console.print(f"  commit point: {payload['commit_point']}")
    table = Table(title="Writer ladder (plan-only)")
    table.add_column("#")
    table.add_column("stage")
    table.add_column("state")
    table.add_column("plan command")
    for stage in payload["stages"]:
        color = _STAGE_COLORS.get(stage["state"], "yellow")
        table.add_row(
            str(stage["order"]),
            stage["name"],
            f"[{color}]{stage['state']}[/{color}]",
            stage["plan_command"],
        )
    Console().print(table)
    console.print("  blockers:")
    for item in payload["blockers"]:
        console.print(f"    [red]-[/red] {item}")
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']} | "
        f"live executor: {payload['live_executor']}"
    )


def _print_rehearsal(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]Stock writer nandsim rehearsal[/bold] — family "
        f"{payload['family']} ({payload['layout_source']})"
    )
    if payload["synthetic_layout_note"]:
        console.print(f"  [yellow]geometry:[/yellow] {payload['synthetic_layout_note']}")
    console.print(
        f"  erase block: {payload['erase_block']:#x} | program: "
        f"{payload['program_length']} ops | payloads: "
        f"{payload.get('payload_provenance', 'synthetic_rehearsal_members')}"
    )
    color = "red" if payload["classification"] == CLASS_REHEARSAL_FAILED else "green"
    console.print(
        f"  [{color}]classification: {payload['classification']}[/{color}]"
        + (
            f" (power loss after op {payload['fault_cut']})"
            if payload["fault_cut"] is not None
            else ""
        )
    )
    if payload["error"]:
        console.print(f"  [red]error:[/red] {payload['error']}")
    table = Table(title="op ledger (simulated)")
    table.add_column("#", justify="right")
    table.add_column("op")
    table.add_column("target")
    table.add_column("len", justify="right")
    table.add_column("step", justify="right")
    table.add_column("commit")
    table.add_column("verified")
    for entry in payload["ops"]:
        table.add_row(
            str(entry["seq"]),
            entry["op"],
            f"{entry['partition']} @ {entry['offset']}",
            entry["length"],
            str(entry["step"]),
            "[cyan]COMMIT[/cyan]" if entry["commit"] else "",
            "[green]yes[/green]" if entry["verified"] else "[red]NO[/red]",
        )
    Console().print(table)
    for note in payload["notes"]:
        console.print(f"  note: {note}")
    if payload["preserved_stock"]:
        bad = [
            p for p in payload["preserved_stock"] if not p["stock_byte_identical"]
        ]
        console.print(
            "  preserved partitions stock-byte-identical: "
            + ("ALL" if not bad else f"DRIFTED {[p['partition'] for p in bad]}")
        )
    if payload["marker_check"]:
        state = (
            "stock (untouched)"
            if payload["marker_check"]["stock_byte_identical"]
            else "[red]DRIFTED[/red]"
        )
        console.print(
            f"  XIL marker block {payload['marker_check']['block']}: {state}"
        )
    if payload["rollback"]:
        console.print(f"  rollback: {payload['rollback']['verdict']}")
    console.print(
        f"  simulation-only: {payload['simulation']} | device_contact: "
        f"{payload['device_contact']} | authorizes_execution: "
        f"{payload['authorizes_execution']}"
    )


def _print_sweep(payload: tuple[dict, ...], family: str) -> None:
    console = Console()
    console.print(
        f"[bold]Power-loss fault sweep[/bold] — family {family} "
        f"({len(payload)} op-boundary cuts)"
    )
    table = Table(title="cut points vs the family atomicity model")
    table.add_column("ops executed", justify="right")
    table.add_column("classification")
    table.add_column("preserved stock")
    if any(entry["marker_stock"] is not None for entry in payload):
        table.add_column("marker stock")
    for entry in payload:
        table.add_row(
            str(entry["ops_executed"]),
            entry["bucket"],
            "[green]yes[/green]" if entry["preserved_all_stock"] else "[red]NO[/red]",
            *(
                ["[green]yes[/green]" if entry["marker_stock"] else "[red]NO[/red]"]
                if any(e["marker_stock"] is not None for e in payload)
                else []
            ),
        )
    Console().print(table)


def _print_manifest(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]Capsule-member manifest[/bold] — family {payload['family']}"
    )
    console.print(f"  source: {payload['source']}")
    console.print(f"  layout basis: {payload['layout_basis']}")
    console.print(f"  manifest sha256: {payload['manifest_sha256']}")
    table = Table(title="pinned members")
    table.add_column("member")
    table.add_column("sha256 (first 16)", justify="left")
    table.add_column("size", justify="right")
    table.add_column("on-flash", justify="right")
    table.add_column("targets")
    for member in payload["members"]:
        spots = ", ".join(
            f"{spot['partition']}@{spot['offset']:#x}" for spot in member["targets"]
        )
        table.add_row(
            member["name"],
            member["sha256"][:16] + "…",
            f"{member['size_bytes']:#x}",
            f"{member['flash_length']:#x}",
            spots,
        )
    Console().print(table)
    for gate in payload["gates"]:
        console.print(f"  [yellow]gate:[/yellow] {gate}")
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']} | live executor: "
        f"{payload['live_executor']}"
    )


def _read_capture(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="strict") as handle:
        return handle.read()


def _manifest_rehearsal_inputs(
    manifest_path: Optional[str], payloads_dir: Optional[str]
) -> tuple[Optional[dict[str, int]], Optional[dict[str, bytes]], str]:
    """Load a manifest (and optional digest-verified real member bytes)
    for the rehearse/emit paths. Returns the member-length override, the
    member bytes (or None), and the honest provenance label."""

    if manifest_path is None:
        if payloads_dir is not None:
            raise ManifestError(
                "--payloads-dir requires --manifest (digests are verified "
                "against the manifest pins)"
            )
        return None, None, rehearse_payload_provenance(None, None)
    manifest = load_writer_manifest(Path(manifest_path))
    if payloads_dir is None:
        return (
            manifest.flash_lengths(),
            None,
            rehearse_payload_provenance(manifest, None),
        )
    member_bytes = load_member_bytes(manifest, Path(payloads_dir))
    return (
        manifest.flash_lengths(),
        member_bytes,
        rehearse_payload_provenance(manifest, member_bytes),
    )


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.mode == "contract":
        try:
            payload = stock_first_install_writer_contract(args.family)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_contract(payload)
        return 0

    if args.mode == "match":
        try:
            canonical_stock_family(args.family)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        try:
            text = _read_capture(args.proc_mtd)
        except OSError as exc:
            print(f"error: cannot read {args.proc_mtd}: {exc}", file=sys.stderr)
            return 2
        report = match_stock_nand_map(text, args.family)
        payload = report.to_dict()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_match(payload)
        return 0 if payload["verdict"].startswith("layout_match") else 1

    if args.mode == "rehearse":
        try:
            canonical_stock_family(args.family)
            member_lengths, member_bytes, provenance = (
                _manifest_rehearsal_inputs(args.manifest, args.payloads_dir)
            )
        except (ValueError, ManifestError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.sweep:
            entries = rehearse_fault_sweep(
                args.family,
                member_lengths=member_lengths,
                member_bytes=member_bytes,
                payload_provenance=provenance,
            )
            if output_format == "json":
                print(json.dumps({"kind": "stock_writer_fault_sweep",
                                  "family": args.family,
                                  "payload_provenance": provenance,
                                  "entries": list(entries)}, indent=2))
            else:
                _print_sweep(entries, args.family)
            ok = all(e["preserved_all_stock"] for e in entries) and all(
                e["marker_stock"] is not False for e in entries
            )
            return 0 if ok else 1
        try:
            run_result = rehearse_stock_writer(
                args.family,
                fault_after_ops=args.fault_after_ops,
                rollback_proof=args.rollback_proof,
                member_lengths=member_lengths,
                member_bytes=member_bytes,
                payload_provenance=provenance,
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        payload = run_result.to_dict()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_rehearsal(payload)
        if payload["classification"] == CLASS_REHEARSAL_FAILED:
            return 1
        if not payload["all_verifies_green"]:
            return 1
        drifted = [
            p["partition"]
            for p in payload["preserved_stock"]
            if not p["stock_byte_identical"]
        ]
        if drifted:
            return 1
        if payload["marker_check"] and not payload["marker_check"][
            "stock_byte_identical"
        ]:
            return 1
        return 0

    if args.mode == "emit-rehearsal":
        member_pins: Optional[dict[str, str]] = None
        manifest_digest: Optional[str] = None
        try:
            canonical_stock_family(args.family)
            if args.manifest:
                manifest = load_writer_manifest(Path(args.manifest))
                member_pins = manifest.payload_digest_pins()
                manifest_digest = manifest.manifest_sha256
            script = emit_nandsim_rehearsal_script(
                args.family,
                nandsim_id_bytes=args.nandsim_id,
                member_pins=member_pins,
                manifest_sha256=manifest_digest,
            )
        except (ValueError, ManifestError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(script)
            except OSError as exc:
                print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
                return 2
        else:
            print(script, end="")
        return 0

    if args.mode == "manifest":
        actions = [
            bool(args.from_dir),
            bool(args.validate),
            bool(args.template),
        ]
        if sum(actions) != 1:
            print(
                "error: choose exactly one of --from-dir / --validate / "
                "--template",
                file=sys.stderr,
            )
            return 2
        try:
            canonical_stock_family(args.family)
            if args.template:
                text = emit_manifest_template(args.family)
            elif args.from_dir:
                manifest = build_writer_manifest(
                    args.family, Path(args.from_dir)
                )
                text = manifest.to_json()
            else:
                manifest = load_writer_manifest(Path(args.validate))
                text = manifest.to_json()
        except (ValueError, ManifestError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(text)
            except OSError as exc:
                print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
                return 2
            return 0
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:  # pragma: no cover - template is valid JSON
            print(text, end="")
            return 0
        if output_format == "json":
            print(text, end="")
        else:
            _print_manifest(payload)
        return 0

    # plan mode
    capture_text = None
    if args.proc_mtd:
        try:
            capture_text = _read_capture(args.proc_mtd)
        except OSError as exc:
            print(f"error: cannot read {args.proc_mtd}: {exc}", file=sys.stderr)
            return 2
    try:
        plan = build_stock_first_install_writer_plan(
            args.family, proc_mtd_text=capture_text
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = plan.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    else:
        _print_plan(payload)
    return 0
