# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent aml-autoscript-install` — the DCENT aml_autoscript micro-USB
install media wrapper (compat gap G-017).

Authors the USB/FAT staging media whose ``aml_autoscript`` (plaintext,
executed by the ALREADY-ON-BOARD vendor Amlogic U-Boot — NOT the ROM
sdc-burn OTP-AES wall) installs the DCENT rootfs payload through the same
admission law as the SSH rootfs-window rail: exact ``${mtdparts}`` map guard
before any erase, CRC-verified ``fatload``, window-only write inside mtd5,
``cmp.b`` readback verify, recovery-flag ``0x01`` commit last.  No
``ubiformat``, no stock-partition write, no env mutation anywhere in the
script.

Subcommands:

* ``contract`` — print the typed media contract + admission law (offline).
* ``plan``     — admit a capsule payload + build the exact media bytes
  in memory. Plan-only; never contacts a miner, never authorizes a write.
* ``author``   — materialize the host staging directory (autoscript +
  payload + manifest). Refuses unpinned/synthetic maps and requires the
  live-witness-pending acknowledgement. Never writes external media.
* ``verify``   — local-only re-admission of an authored directory (frame
  law, deterministic-rebuild equality, member pins).
* ``rehearse`` — the offline-sim twin: run the authored script's command
  program on a strict erase-before-write simulated NAND bank with guard
  negatives, per-op fault sweep and a rollback proof.

Evidence tier on every surface: authored + unit-tested + offline-sim
rehearsed; vendor-U-Boot hush execution and live boot are NOT witnessed.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.aml_autoscript_install import (
    CAPABILITY_EVIDENCE,
    SYNTHETIC_MTDPARTS,
    AmlAutoscriptInstallError,
    author_aml_autoscript_media,
    plan_aml_autoscript_install,
    rehearse_aml_autoscript_media,
    verify_aml_autoscript_media,
)

_EVIDENCE_TIER = (
    "authored + unit-tested + offline-sim-rehearsed (toolbox twin); "
    "vendor-U-Boot hush execution + live boot NOT witnessed (live-pending)"
)


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "aml-autoscript-install",
        help="DCENT aml_autoscript micro-USB install media wrapper (AML, G-017)",
        description=(
            "Authors the micro-USB install media the on-board vendor Amlogic "
            "U-Boot executes (the mechanism VNish ships for A113D-class "
            "installs): a plaintext aml_autoscript window-writer riding the "
            "rootfs-window admission law (exact-map guard, CRC-verified "
            "payload, window-only write, cmp readback, recovery-flag commit). "
            "This rail is authored + offline-sim-rehearsed only — no live "
            "hardware is claimed, no external media write is performed, and "
            "the ROM sdc-burn OTP-AES wall (G-015) is not touched."
        ),
        epilog=(
            "Examples:\n"
            "  dcent aml-autoscript-install contract\n"
            "  dcent aml-autoscript-install plan --capsule DCENTOS_AML3_S19kPro.tar --board-target am3-s19kpro\n"
            "  dcent aml-autoscript-install author --capsule <tar> --output-dir <new-dir> \\\n"
            "      --pin-mtdparts '<live capture>' --execute --acknowledge-live-witness-pending\n"
            "  dcent aml-autoscript-install verify --media-dir <dir>\n"
            "  dcent aml-autoscript-install rehearse --media-dir <dir>   # offline-sim twin\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    subs.add_parser(
        "contract",
        help="Print the typed aml_autoscript install-media contract (offline)",
    )

    plan = subs.add_parser(
        "plan",
        help="Admit the capsule payload + build the exact media bytes (plan-only)",
    )
    plan.add_argument("--capsule", required=True, metavar="PATH", help="DCENT sysupgrade capsule (.tar or extracted dir)")
    plan.add_argument(
        "--board-target",
        required=True,
        help="Board target (am3-s19kpro, am3-s19xp, am3-s19jxp, am3-s21, am3-s21pro, am3-s21xp)",
    )
    plan.add_argument(
        "--pin-mtdparts",
        default="",
        metavar="STRING",
        help=(
            "Operator-pinned exact ${mtdparts} string from the live unit "
            "class's capture; without it the synthesized s19k-class rehearsal "
            "map is used and authoring refuses"
        ),
    )

    author = subs.add_parser(
        "author",
        help="Materialize the host staging directory (host-only; never a device write)",
    )
    author.add_argument("--capsule", required=True, metavar="PATH", help="DCENT sysupgrade capsule (.tar or extracted dir)")
    author.add_argument(
        "--board-target",
        required=True,
        metavar="TARGET",
        help="Board target (am3-s19kpro, am3-s19xp, am3-s19jxp, am3-s21, am3-s21pro, am3-s21xp)",
    )
    author.add_argument(
        "--output-dir",
        required=True,
        metavar="NEW_DIR",
        help="New no-clobber host directory for the staging media",
    )
    author.add_argument(
        "--pin-mtdparts",
        required=True,
        metavar="STRING",
        help="Exact ${mtdparts} capture string embedded as the on-device map guard",
    )
    author.add_argument(
        "--execute",
        action="store_true",
        help="Actually write the staging directory (default: plan only)",
    )
    author.add_argument(
        "--acknowledge-live-witness-pending",
        action="store_true",
        help=(
            "Acknowledge the evidence tier: authored + sim-rehearsed; vendor "
            "U-Boot hush execution and live boot are NOT witnessed"
        ),
    )

    verify = subs.add_parser(
        "verify",
        help="Local-only re-admission of an authored staging directory",
    )
    verify.add_argument("--media-dir", required=True, metavar="DIR", help="Authored staging directory")

    rehearse = subs.add_parser(
        "rehearse",
        help="Offline-sim twin over the authored script bytes (faults, negatives, rollback)",
    )
    rehearse.add_argument("--media-dir", required=True, metavar="DIR", help="Authored staging directory")
    rehearse.add_argument(
        "--no-fault-sweep",
        action="store_true",
        help="Skip the per-op fault-injection sweep (guards + negatives still run)",
    )
    parser.set_defaults(func=run)


def _print_contract() -> None:
    console = Console()
    console.print("[bold]DCENT aml_autoscript USB install-media contract[/bold]")
    console.print("  mechanism: aml_autoscript executed by the on-board vendor U-Boot (NOT the ROM sdc-burn wall)")
    console.print("  shape: U-Boot legacy script image (held vendor frame law: os=5 arch=22 type=6 comp=0, CRC32 header+payload)")
    console.print("  writer: fail-closed window-writer v1 — map guard / CRC-verified fatload / mtd5 window write / cmp.b readback / recovery-flag 0x01 commit")
    console.print("  laws: never ubiformat; never a stock-partition write; zero setenv/saveenv (no env mutation); every write offset inside mtd5")
    console.print("  board admission: am3-s19kpro, am3-s19xp, am3-s19jxp, am3-s21, am3-s21pro, am3-s21xp (pinned A113D geometry + twin-proven transaction)")
    console.print(f"  synthetic rehearsal map: {SYNTHETIC_MTDPARTS}")
    console.print("  command capability evidence:")
    for command_class, evidence, note in CAPABILITY_EVIDENCE:
        console.print(f"    [cyan]{command_class}[/cyan] — {evidence}: {note}")
    console.print(f"  evidence tier: [yellow]{_EVIDENCE_TIER}[/yellow]")


def _print_plan(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]aml_autoscript install media plan[/bold]: state={payload['state']} "
        f"target={payload['board_target']}"
    )
    console.print(f"  mechanism: {payload['mechanism']}")
    capsule_payload = payload["payload"]
    console.print(
        f"  payload: {capsule_payload['state']} root={capsule_payload['root_size_bytes']}B "
        f"sha256={capsule_payload['root_sha256'][:16]}… signature={capsule_payload['signature_state']}"
    )
    console.print(f"  pinned map: {payload['pinned_mtdparts']}")
    console.print(f"  synthetic map: {payload['map_is_synthetic']}")
    console.print(f"  autoscript sha256: {payload['autoscript_sha256']}")
    table = Table(title="Authored command body (plan-only)")
    table.add_column("#", justify="right")
    table.add_column("command")
    for index, command in enumerate(payload["commands"], start=1):
        table.add_row(str(index), command)
    Console().print(table)
    for failure in payload["failures"]:
        console.print(f"  [red]blocker:[/red] {failure}")
    console.print(f"  evidence tier: [yellow]{payload['evidence_tier']}[/yellow]")
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']} | "
        f"external_media_write_authorized: {payload['external_media_write_authorized']}"
    )


def _print_author(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(f"[bold]aml_autoscript media author[/bold]: {payload['author_state']}")
    console.print(f"  output: {payload['output_directory']}")
    console.print(f"  members: {', '.join(payload['members']) or '-'}")
    console.print(f"  note: {payload['note']}")
    for failure in payload["failures"]:
        console.print(f"  [red]blocker:[/red] {failure}")
    console.print(
        f"  host_staging_only: {payload.get('host_staging_only', True)} | "
        f"authorization: {payload.get('authorization', False)} | "
        f"device_contact: none"
    )


def _print_verify(report: dict[str, Any]) -> None:
    console = Console()
    console.print(f"[bold]aml_autoscript media verify[/bold]: {report['state']}")
    console.print(f"  media dir: {report['media_directory']}")
    console.print(f"  board target: {report['board_target'] or '-'}")
    console.print(f"  autoscript sha256: {report['autoscript_sha256']}")
    console.print(f"  root sha256: {report['root_sha256']}")
    console.print(f"  signature state: {report['signature_state'] or '-'}")
    console.print(f"  boot_execution_witnessed: {report['boot_execution_witnessed']}")
    for failure in report["failures"]:
        console.print(f"  [red]failure:[/red] {failure}")


def _print_rehearsal(report: dict[str, Any]) -> None:
    console = Console()
    color = "green" if report["verdict"] == "PASS" else "red"
    console.print(f"[{color}]aml_autoscript rehearsal verdict: {report['verdict']}[/{color}] ({report['state']})")
    console.print(f"  window bytes sha256: {report['window_bytes_sha256']}")
    console.print(f"  recovery flag: {report['flag_byte_hex']}")
    console.print(
        "  stock partitions: "
        + ", ".join(f"{name}={state}" for name, state in sorted(report["stock_partitions"].items()))
    )
    console.print(f"  rollback proof: {report['rollback_verified']}")
    console.print("  guard negatives:")
    for negative in report["negatives"]:
        console.print(
            f"    {negative['negative']}: refused={negative['refused']} "
            f"destructive_ops={negative['destructive_ops_before_refusal']} "
            f"marker={negative['marker']}"
        )
    console.print(f"  fault sweep: {len(report['fault_sweep'])} op boundaries")
    for failure in report["failures"]:
        console.print(f"  [red]failure:[/red] {failure}")
    console.print(f"  [yellow]evidence tier: {report['evidence_tier']}[/yellow]")


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.mode == "contract":
        _print_contract()
        return 0

    if args.mode == "plan":
        try:
            plan = plan_aml_autoscript_install(
                args.capsule,
                args.board_target,
                pinned_mtdparts=str(getattr(args, "pin_mtdparts", "") or ""),
            )
        except AmlAutoscriptInstallError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        payload = plan.to_dict()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_plan(payload)
        # A synthetic-map plan is still a successful (rehearsal-scoped) plan;
        # only an unadmitted payload refuses.
        return 0 if plan.payload.admitted else 1

    if args.mode == "author":
        try:
            plan = plan_aml_autoscript_install(
                args.capsule,
                args.board_target,
                pinned_mtdparts=str(args.pin_mtdparts or ""),
            )
            result = author_aml_autoscript_media(
                plan,
                args.output_dir,
                execute=bool(args.execute),
                acknowledge_live_witness_pending=bool(args.acknowledge_live_witness_pending),
            )
        except AmlAutoscriptInstallError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        payload = result.to_dict()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_author(payload)
        return 0 if result.success else 1

    if args.mode == "verify":
        try:
            report = verify_aml_autoscript_media(args.media_dir)
        except AmlAutoscriptInstallError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if output_format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            _print_verify(report.to_dict())
        return 0 if report.state == "media_verified_local_only" else 1

    if args.mode == "rehearse":
        try:
            report = rehearse_aml_autoscript_media(
                args.media_dir, fault_sweep=not bool(args.no_fault_sweep)
            )
        except AmlAutoscriptInstallError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if output_format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            _print_rehearsal(report.to_dict())
        return 0 if report.verdict == "PASS" else 1

    return 2
