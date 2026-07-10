# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""asic command — unified hardware-RE parent.

Folds 4 standalone tools under `tools/` into a single discoverable
subcommand surface:

  - `dcent asic init-gen <chip>`     emit cold-boot init sequence
  - `dcent asic i2c-scan <ip>`       SSH-orchestrated `i2cdetect`
  - `dcent asic fpga-regs <ip>`      SSH-orchestrated `devmem` register dump
  - `dcent asic pic-analyze <ip>`    SSH log scrape + PIC i2c cross-walk

All target-contacting subcommands are READ-only. The original
standalone tools at `tools/init_sequence_generator.py`,
`tools/i2c_scanner.py`, `tools/fpga_register_scanner.py`,
`tools/pic_protocol_analyzer.py` are preserved and continue to work
unchanged (the engine modules under `dcent_toolbox.core.asic.*` import
them by file path).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from typing import Any

from dcent_toolbox.core.asic import (
    fpga_regs,
    i2c_scan,
    init_gen,
    pic_analyze,
)
from dcent_toolbox.cli.commands.ssh import resolve_password


# ---------------------------------------------------------------------------
# Unified output-format contract (CLI-1 / PB-10).
#
# Every subcommand honours the GLOBAL ``output_format`` set by the
# top-level ``--json`` / ``--csv`` flags (cli/common.py). Subcommands
# that support an extra format register it as ``--<fmt>`` store_const
# into the same ``output_format`` destination (the pattern memory.py /
# doctor.py use), NOT a divergent local ``--output`` enum.
#
# ``--csv`` is NEVER a silent no-op: a command either emits real CSV or
# prints a clear "csv not supported" error to stderr and exits nonzero.
# ---------------------------------------------------------------------------


def _resolve_format(args: argparse.Namespace, default: str = "table") -> str:
    """Resolve the effective output format for a handler.

    The global ``--json`` / ``--csv`` flags (and the per-command
    ``--<fmt>`` store_const aliases) all write into ``output_format``.
    They default to ``argparse.SUPPRESS`` on subparsers, so the
    attribute may be absent when the operator passed nothing — fall back
    to ``default`` in that case.
    """
    return getattr(args, "output_format", default) or default


def _csv_unsupported(command: str) -> int:
    """Emit the canonical 'csv not supported' error and return exit code.

    Used by commands whose data is not a flat row set. Never falls back
    to a silent table (the PB-10 footgun this contract eliminates).
    """
    print(
        f"error: csv output is not supported for `{command}`; use --json",
        file=sys.stderr,
    )
    return 2


def _emit_csv_rows(rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    """Write a list of dict rows as CSV to stdout."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _csv_cell(row.get(k, "")) for k in fieldnames})
    sys.stdout.write(out.getvalue())


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ";".join(str(v) for v in value)
    return str(value)


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "asic",
        help="Hardware-RE tools: ASIC init, I²C scan, FPGA regs, PIC analyzer",
        description=(
            "Unified hardware-RE tool surface. Folds four standalone "
            "tools under tools/ into one discoverable parent. All "
            "target-contacting subcommands (i2c-scan, fpga-regs, "
            "pic-analyze) are READ-only — no PIC writes, no FPGA "
            "writes, no I²C writes, no firmware mutation."
        ),
    )
    asic_sub = p.add_subparsers(dest="asic_command", required=False)

    # --- init-gen ---
    p_init = asic_sub.add_parser(
        "init-gen",
        help="Generate cold-boot ASIC init sequence (local, no target contact)",
        description=(
            "Emit a complete ASIC init sequence (chain inactive, "
            "address assignment, baud / PLL / ticket-mask / version-"
            "rolling) for a given chip family. Output is raw hex by "
            "default; --annotated/--python (or --format) give "
            "explanations or a Python byte-array literal, and --json "
            "wraps the hex sequence. csv is not supported. Wraps "
            "tools/init_sequence_generator.py."
        ),
    )
    p_init.add_argument(
        "chip",
        # Static mirror — registration runs for every `dcent` call and
        # MUST NOT force the standalone tool to load (pruned pip dist
        # has no tools/). The handler still uses the real lazily-loaded
        # CHIP_CONFIGS; drift is regression-pinned.
        choices=list(init_gen.CHIP_FAMILIES),
        help="Chip family (bm1366, bm1368, bm1370, bm1397, bm1362, ...)",
    )
    p_init.add_argument("--chips", type=int, default=None,
                        help="Number of chips in chain (default: chip-specific)")
    p_init.add_argument("--freq", type=float, default=None,
                        help="Target hash frequency MHz (default: chip-specific)")
    p_init.add_argument("--voltage", type=float, default=None,
                        help="Target voltage per domain (annotation only)")
    p_init.add_argument("--baud", type=int, default=115200, help="UART baud rate")
    p_init.add_argument("--ticket-mask", type=lambda x: int(x, 0), default=0x00,
                        help="Ticket mask / difficulty filter")
    p_init.add_argument("--no-version-rolling", action="store_true",
                        help="Disable BM1366+ version rolling")
    # Unified format contract. ``init-gen`` emits a byte sequence, so it
    # supports hex (default) / annotated / python / json — but NOT csv
    # (a flat row table is meaningless for an init sequence). The global
    # ``--json``/``--csv`` (cli/common.py) feed the same ``output_format``
    # destination; ``--hex``/``--annotated``/``--python`` are the
    # command-specific store_const aliases.
    p_init.add_argument(
        "--format", dest="output_format",
        choices=["hex", "annotated", "python", "json", "csv"],
        default="hex",
        help="Output format (default: hex). csv is not supported.",
    )
    p_init.add_argument("--hex", dest="output_format", action="store_const",
                        const="hex", help="Output raw hex (default)")
    p_init.add_argument("--annotated", dest="output_format", action="store_const",
                        const="annotated", help="Output annotated explanation")
    p_init.add_argument("--python", dest="output_format", action="store_const",
                        const="python", help="Output a Python byte-array literal")
    p_init.set_defaults(func=_run_init_gen)

    # --- i2c-scan ---
    p_i2c = asic_sub.add_parser(
        "i2c-scan",
        help="Run i2cdetect over SSH and decode the matrix",
        description=(
            "SSH into the target and run `i2cdetect -y <bus>` for each "
            "bus 0..--max-bus, then decode every responding address "
            "against the canonical Antminer/Bitmain device map. "
            "READ-only — i2cdetect probes the bus without writing."
        ),
    )
    p_i2c.add_argument("ip", help="Target miner IP")
    p_i2c.add_argument("--user", default="root", help="SSH user (default: root)")
    p_i2c.add_argument("--bus", type=int, default=None,
                       help="Scan only this bus (default: all)")
    p_i2c.add_argument("--max-bus", type=int, default=7,
                       help="Max bus to scan when --bus not given (default: 7)")
    p_i2c.add_argument("--timeout", type=float, default=10.0)
    _add_format_args(p_i2c)
    _add_password_args(p_i2c)
    p_i2c.set_defaults(func=_run_i2c_scan)

    # --- fpga-regs ---
    p_fpga = asic_sub.add_parser(
        "fpga-regs",
        help="Read FPGA registers via devmem over SSH",
        description=(
            "SSH into the target and read each known FPGA register at "
            "AXI_BASE+offset using BusyBox `devmem 0xADDR 32`. Decodes "
            "every value through the canonical FPGA_REGISTERS table. "
            "READ-only — devmem reads do not mutate state."
        ),
    )
    p_fpga.add_argument("ip", help="Target miner IP")
    p_fpga.add_argument("--user", default="root", help="SSH user (default: root)")
    p_fpga.add_argument("--axi-base", type=lambda x: int(x, 0),
                        default=fpga_regs.AXI_BASE,
                        help=f"AXI base address (default: 0x{fpga_regs.AXI_BASE:08X})")
    p_fpga.add_argument("--offset", type=lambda x: int(x, 0), action="append",
                        default=None,
                        help="Read only this offset (repeatable; default: all known)")
    p_fpga.add_argument("--timeout", type=float, default=10.0)
    _add_format_args(p_fpga)
    _add_password_args(p_fpga)
    p_fpga.set_defaults(func=_run_fpga_regs)

    # --- pic-analyze ---
    p_pic = asic_sub.add_parser(
        "pic-analyze",
        help="Capture PIC↔I²C activity from logs over SSH and cross-walk",
        description=(
            "SSH into the target, tail dmesg + miner logs, scrape any "
            "PIC / I²C activity lines, and (when --model is given) "
            "cross-walk seen addresses against the canonical PIC / "
            "temp / EEPROM map for that model. READ-only — only "
            "`dmesg` and `tail` are issued."
        ),
    )
    p_pic.add_argument("ip", help="Target miner IP")
    p_pic.add_argument("--user", default="root", help="SSH user (default: root)")
    p_pic.add_argument("--model", default=None,
                       # Static mirror — registration must not force the
                       # standalone tool to load (pruned pip dist).
                       help="Model key (one of: "
                            f"{', '.join(pic_analyze.KNOWN_MODELS)})")
    p_pic.add_argument("--lines", type=int, default=200,
                       help="Tail length for each log source (default: 200)")
    p_pic.add_argument("--log", action="append", default=None,
                       help="Extra log path to scrape (repeatable)")
    p_pic.add_argument("--timeout", type=float, default=15.0)
    _add_format_args(p_pic)
    _add_password_args(p_pic)
    p_pic.set_defaults(func=_run_pic_analyze)

    p.set_defaults(func=_run_help)


def _add_format_args(parser: argparse.ArgumentParser) -> None:
    """Wire the unified table/json/csv format selector onto a subparser.

    The canonical ``--format`` enum (dest ``output_format``) plus the
    global ``--json`` / ``--csv`` flags (cli/common.py) all share the
    same destination, so an operator can write ``--format json`` or just
    ``--json`` interchangeably. csv is accepted everywhere these
    subcommands use — they all decode to flat row sets.
    """
    parser.add_argument(
        "--format", dest="output_format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )


def _add_password_args(parser: argparse.ArgumentParser) -> None:
    """Same password resolution surface used by `dcent ssh`."""
    parser.add_argument("--password", default=None,
                        help="SSH password (explicit; overrides others)")
    parser.add_argument("--password-file", default=None,
                        help="Path to file whose first line is the password")
    parser.add_argument("--credentials-key", default=None,
                        help="Lookup key in ~/.dcent/credentials.json")


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def _run_help(args: argparse.Namespace) -> None:
    print(
        "dcent asic — hardware-RE tool surface (READ-only on target).\n"
        "\n"
        "Subcommands:\n"
        "  init-gen     <chip>       generate cold-boot ASIC init sequence\n"
        "  i2c-scan     <ip>         run i2cdetect over SSH + decode\n"
        "  fpga-regs    <ip>         read FPGA regs via devmem over SSH\n"
        "  pic-analyze  <ip>         scrape PIC/I²C activity from target logs\n"
        "\n"
        "Run `dcent asic <subcommand> --help` for full options.",
        file=sys.stderr,
    )
    sys.exit(2)


def _run_init_gen(args: argparse.Namespace) -> None:
    output_format = _resolve_format(args, default="hex")
    if output_format == "csv":
        sys.exit(_csv_unsupported("asic init-gen"))
    # The engine only knows hex/annotated/python; json wraps hex.
    engine_format = output_format if output_format in (
        "hex", "annotated", "python",
    ) else "hex"

    try:
        result = init_gen.generate(
            chip=args.chip,
            num_chips=args.chips,
            freq_mhz=args.freq,
            voltage=args.voltage,
            baud=args.baud,
            ticket_mask=args.ticket_mask,
            enable_version_rolling=not args.no_version_rolling,
            output=engine_format,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    if output_format == "json":
        payload = {
            "chip": result.chip,
            "num_chips": result.num_chips,
            "target_freq_mhz": result.target_freq_mhz,
            "target_voltage": result.target_voltage,
            "target_baud": result.target_baud,
            "output_format": "hex",
            "pll_info": result.pll_info,
            "sequence_hex": result.formatted,
        }
        print(json.dumps(payload, indent=2, default=str))
        return

    print(result.formatted)


def _run_i2c_scan(args: argparse.Namespace) -> None:
    password = resolve_password(args)
    if args.bus is not None:
        buses = [args.bus]
    else:
        buses = list(range(0, args.max_bus + 1))

    result = i2c_scan.scan_target_sync(
        args.ip,
        user=args.user,
        password=password,
        buses=buses,
        timeout=args.timeout,
    )

    fmt = _resolve_format(args)
    if fmt == "json":
        print(json.dumps(result.as_dict(), indent=2, default=str))
        return
    if fmt == "csv":
        rows: list[dict[str, Any]] = []
        for bus_num in result.buses_scanned:
            bus_res = result.buses[bus_num]
            if bus_res.error or not bus_res.addresses:
                rows.append({
                    "target": result.target,
                    "user": result.user,
                    "bus": bus_num,
                    "addr": "",
                    "device_type": "",
                    "description": bus_res.error or "(no devices)",
                })
                continue
            for hit in bus_res.devices:
                rows.append({
                    "target": result.target,
                    "user": result.user,
                    "bus": bus_num,
                    "addr": hit.addr_hex,
                    "device_type": hit.device_type,
                    "description": hit.description,
                })
        _emit_csv_rows(
            rows,
            ["target", "user", "bus", "addr", "device_type", "description"],
        )
        return

    _print_i2c_table(result)


def _print_i2c_table(result: i2c_scan.I2CScanResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    if result.raw_detect_path_check:
        print(f"i2cdetect: {result.raw_detect_path_check}")
    print(f"\nI²C scan {result.target} (user={result.user}):")
    print(f"  buses scanned : {result.buses_scanned}")
    print(f"  buses present : {result.buses_present}")
    for bus_num in result.buses_scanned:
        bus_res = result.buses[bus_num]
        if bus_res.error:
            print(f"\n  bus {bus_num}: ERROR — {bus_res.error}")
            continue
        if not bus_res.addresses:
            print(f"\n  bus {bus_num}: (no devices)")
            continue
        print(f"\n  bus {bus_num}: {len(bus_res.addresses)} device(s)")
        for hit in bus_res.devices:
            print(f"    {hit.addr_hex}  {hit.device_type:<20} {hit.description}")


def _run_fpga_regs(args: argparse.Namespace) -> None:
    password = resolve_password(args)
    offsets = args.offset
    if offsets is not None and not offsets:
        offsets = None

    result = fpga_regs.read_registers_sync(
        args.ip,
        user=args.user,
        password=password,
        offsets=offsets,
        axi_base=args.axi_base,
        timeout=args.timeout,
    )

    fmt = _resolve_format(args)
    if fmt == "json":
        print(json.dumps(result.as_dict(), indent=2, default=str))
        return
    if fmt == "csv":
        rows = []
        for r in result.registers:
            rows.append({
                "target": result.target,
                "user": result.user,
                "axi_base": f"0x{result.axi_base:08X}",
                "offset": r.offset_hex,
                "name": r.name,
                "value": r.value_hex or "",
                "decoded": "" if r.error else _short_decoded(r.decoded or {}),
                "error": r.error or "",
            })
        _emit_csv_rows(
            rows,
            ["target", "user", "axi_base", "offset", "name",
             "value", "decoded", "error"],
        )
        return

    _print_fpga_table(result)


def _print_fpga_table(result: fpga_regs.FpgaScanResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    print(
        f"\nFPGA register dump {result.target} (user={result.user}) "
        f"@ AXI 0x{result.axi_base:08X}:"
    )
    fmt = "  {ofs:<7} {name:<28} {val:<12} {extra}"
    print(fmt.format(ofs="OFFSET", name="NAME", val="VALUE", extra="DECODED / ERR"))
    print(fmt.format(ofs="------", name="----", val="-----", extra="-------------"))
    for r in result.registers:
        extra = ""
        if r.error:
            extra = f"ERR: {r.error}"
        elif r.decoded:
            extra = _short_decoded(r.decoded)
        print(fmt.format(
            ofs=r.offset_hex,
            name=r.name,
            val=r.value_hex or "—",
            extra=extra,
        ))


def _short_decoded(decoded: dict[str, Any]) -> str:
    parts = []
    for k, v in decoded.items():
        parts.append(f"{k}={v}")
    s = ", ".join(parts)
    return s if len(s) <= 64 else s[:61] + "..."


def _run_pic_analyze(args: argparse.Namespace) -> None:
    password = resolve_password(args)

    try:
        result = pic_analyze.analyze_target_sync(
            args.ip,
            user=args.user,
            password=password,
            model=args.model,
            log_lines=args.lines,
            timeout=args.timeout,
            log_paths=args.log,
        )
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    fmt = _resolve_format(args)
    if fmt == "json":
        print(json.dumps(result.as_dict(), indent=2, default=str))
        return
    if fmt == "csv":
        rows = []
        for src in result.sources:
            addrs = ";".join(f"0x{a:02X}" for a in src.addresses_seen)
            rows.append({
                "target": result.target,
                "user": result.user,
                "model": result.model or "",
                "source": src.source,
                "pic_lines": len(src.pic_lines),
                "addresses_seen": addrs,
                "error": src.error or "",
            })
        _emit_csv_rows(
            rows,
            ["target", "user", "model", "source",
             "pic_lines", "addresses_seen", "error"],
        )
        return

    _print_pic_table(result)


def _print_pic_table(result: pic_analyze.PicAnalyzeResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    print(
        f"\nPIC log scrape {result.target} (user={result.user}) "
        f"model={result.model or '(none)'}"
    )
    if result.model_map:
        print(f"  voltage controller : {result.model_map['voltage_controller']}")
        print(f"  has PIC            : {result.model_map['has_pic']}")
        print(f"  pic base addr      : 0x{result.model_map['pic_base_addr']:02X}")
    for src in result.sources:
        if src.error:
            print(f"\n  source {src.source}: ERROR — {src.error}")
            continue
        if not src.pic_lines and not src.addresses_seen:
            continue
        print(
            f"\n  source {src.source}: {len(src.pic_lines)} PIC line(s), "
            f"{len(src.addresses_seen)} address(es) seen"
        )
        if src.addresses_seen:
            hex_list = ", ".join(f"0x{a:02X}" for a in src.addresses_seen)
            print(f"    addresses : {hex_list}")
        # show up to 10 pic_lines to avoid drowning the operator
        for ln in src.pic_lines[:10]:
            print(f"    | {ln}")
        if len(src.pic_lines) > 10:
            print(f"    ... ({len(src.pic_lines) - 10} more)")

    if result.cross_walk:
        slots = result.cross_walk.get("slots", {})
        unknown = result.cross_walk.get("unknown_addresses", [])
        if slots:
            print("\n  cross-walk (observed → model role):")
            for slot, hits in slots.items():
                print(f"    slot {slot}:")
                for h in hits:
                    print(f"      {h['addr_hex']:<6} {h['role']}")
        if unknown:
            print(f"\n  unknown addresses (not in model map): {', '.join(unknown)}")
