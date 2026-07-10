# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""live command — live-hardware-as-a-debugger trio.

SSH-execute against a running miner to peek/poke memory-mapped regions,
probe a hash chain UART, and dump bitstream-aware FPGA register state.

  - `dcent live devmem peek <ip> <addr> [--width 32]`
       READ-only — `devmem 0xADDR <W>` over SSH, decoded.
  - `dcent live devmem poke <ip> <addr> <value> [--width 32] --yes-i-know-what-im-doing`
       DESTRUCTIVE — REFUSES without the exact long-form flag. ALSO
       refuses any address in the hardcoded
       :data:`dcent_toolbox.core.live.devmem.DANGEROUS_ADDRESSES`
       blocklist EVEN with the flag set. The blocklist is final.
  - `dcent live probe-chain <ip> --chain <n>`
       READ-only — sends one GetAddress broadcast to the chain UART
       (profile-resolved) and decodes the chip responses.
  - `dcent live fpga regdump <ip> [--bitstream stock|braiins|dcent]`
       READ-only — wraps :mod:`dcent_toolbox.core.asic.fpga_regs` with
       multi-base bitstream awareness.

The SSH password resolution follows the documented precedence used by
every other target-contacting subcommand (`--password` > `--password-file` >
`--credentials-key` > env > keychain).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from typing import Any

from dcent_toolbox.cli.commands.ssh import resolve_password
from dcent_toolbox.core.live import devmem, fpga_regdump, probe_chain


# ---------------------------------------------------------------------------
# Unified output-format contract (CLI-1 / PB-10).
#
# Every subcommand honours the GLOBAL ``output_format`` set by the
# top-level ``--json`` / ``--csv`` flags (cli/common.py). The
# command-specific ``--format`` selector writes into the same
# destination. ``--csv`` is never a silent no-op: a command either emits
# real CSV rows or prints a clear "csv not supported" error to stderr
# and exits nonzero.
# ---------------------------------------------------------------------------


def _resolve_format(args: argparse.Namespace, default: str = "table") -> str:
    """Resolve the effective output format for a handler."""
    return getattr(args, "output_format", default) or default


def _add_format_args(parser: argparse.ArgumentParser) -> None:
    """Wire the unified table/json/csv selector onto a subparser."""
    parser.add_argument(
        "--format", dest="output_format",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format (default: table)",
    )


def _csv_unsupported(command: str) -> int:
    """Emit the canonical 'csv not supported' error and return exit code."""
    print(
        f"error: csv output is not supported for `{command}`; use --json",
        file=sys.stderr,
    )
    return 2


def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return ";".join(str(v) for v in value)
    return str(value)


def _emit_csv_rows(rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    """Write a list of dict rows as CSV to stdout."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: _csv_cell(row.get(k, "")) for k in fieldnames})
    sys.stdout.write(out.getvalue())


# The literal CLI flag that operators must pass to authorise a poke.
# Stored as a module constant so tests can assert the exact string
# (no shorter alias is permitted by the contract).
POKE_CONFIRM_FLAG = "--yes-i-know-what-im-doing"


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "live",
        help="Live-hardware-as-debugger: devmem peek/poke, chain probe, FPGA regdump",
        description=(
            "Turn a running miner into a debug surface via SSH. peek / "
            "probe-chain / fpga regdump are READ-only. devmem poke is "
            "destructive: it REFUSES unless the operator passes "
            f"{POKE_CONFIRM_FLAG} AND the address is not in the "
            "hardcoded dangerous-address blocklist. The blocklist is "
            "final and cannot be bypassed by any flag."
        ),
    )
    live_sub = p.add_subparsers(dest="live_command", required=False)

    # --- devmem ----------------------------------------------------------
    p_dm = live_sub.add_parser(
        "devmem",
        help="Peek/poke memory-mapped regions via BusyBox devmem over SSH",
        description=(
            "BusyBox devmem-over-SSH. peek is READ-only. poke is "
            "double-gated: --yes-i-know-what-im-doing flag + hardcoded "
            "dangerous-address blocklist (FPGA CTRL_REG, dsPIC "
            "corruption window, voltage controllers, GPIO power rails)."
        ),
    )
    dm_sub = p_dm.add_subparsers(dest="devmem_command", required=False)

    # --- devmem peek
    p_peek = dm_sub.add_parser(
        "peek",
        help="Read a memory address via devmem (READ-only)",
        description=(
            "SSH-execute `devmem 0xADDR <width>` on the target and "
            "decode the resulting hex value. READ-only — the command "
            "has no write-form (no third value-to-write argument)."
        ),
    )
    p_peek.add_argument("ip", help="Target miner IP")
    p_peek.add_argument(
        "address",
        type=_parse_int,
        help="Physical address to read (hex with 0x prefix or decimal)",
    )
    p_peek.add_argument(
        "--width",
        type=int,
        choices=[8, 16, 32, 64],
        default=32,
        help="Access width in bits (default: 32)",
    )
    p_peek.add_argument("--user", default="root", help="SSH user (default: root)")
    p_peek.add_argument("--timeout", type=float, default=10.0)
    _add_format_args(p_peek)
    _add_password_args(p_peek)
    p_peek.set_defaults(func=_run_devmem_peek)

    # --- devmem poke
    p_poke = dm_sub.add_parser(
        "poke",
        help="Write a memory address via devmem (DESTRUCTIVE — double-gated)",
        description=(
            "SSH-execute `devmem 0xADDR <width> <value>` on the target. "
            "DESTRUCTIVE. Two independent gates apply:\n\n"
            f"  1. The exact flag {POKE_CONFIRM_FLAG} must be present. "
            "No shorter alias is accepted.\n"
            "  2. The address must not overlap any entry in the "
            "hardcoded dangerous-address blocklist (FPGA CTRL_REG at "
            "every known bitstream base, dsPIC fw=0x86 corruption "
            "window, voltage controller I²C tunnels, AM335x BB / "
            "Amlogic GPIO power rails).\n\n"
            "The blocklist is FINAL and cannot be bypassed by any flag."
        ),
    )
    p_poke.add_argument("ip", help="Target miner IP")
    p_poke.add_argument(
        "address",
        type=_parse_int,
        help="Physical address to write (hex with 0x prefix or decimal)",
    )
    p_poke.add_argument(
        "value",
        type=_parse_int,
        help="Value to write (hex with 0x prefix or decimal)",
    )
    p_poke.add_argument(
        "--width",
        type=int,
        choices=[8, 16, 32, 64],
        default=32,
        help="Access width in bits (default: 32)",
    )
    p_poke.add_argument("--user", default="root", help="SSH user (default: root)")
    p_poke.add_argument("--timeout", type=float, default=10.0)
    _add_format_args(p_poke)
    # The destructive-confirm flag — no shorter alias by design.
    p_poke.add_argument(
        POKE_CONFIRM_FLAG,
        action="store_true",
        dest="yes_i_know_what_im_doing",
        help=(
            "REQUIRED to authorise a destructive poke. No shorter alias "
            "is accepted. Even with this flag, addresses in the "
            "dangerous-address blocklist are STILL refused — the "
            "blocklist is final."
        ),
    )
    _add_password_args(p_poke)
    p_poke.set_defaults(func=_run_devmem_poke)

    p_dm.set_defaults(func=_run_devmem_help)

    # --- probe-chain ------------------------------------------------------
    p_probe = live_sub.add_parser(
        "probe-chain",
        help="Send GetAddress to a chain UART and decode the response",
        description=(
            "READ-only — sends ONE GetAddress broadcast (0x54 0x05 "
            "0x00 0x00) to the chain UART, reads back, decodes chip "
            "responses. Does NOT run per-chip init writes that can "
            "collapse a working chain (see XIL 2026-05-15 "
            "DCENT_AM2_SKIP_115200_PER_CHIP fix)."
        ),
    )
    p_probe.add_argument("ip", help="Target miner IP")
    p_probe.add_argument(
        "--chain",
        type=int,
        required=True,
        help="Chain index (0-based; profile-resolved UART)",
    )
    p_probe.add_argument(
        "--profile",
        choices=probe_chain.list_profiles(),
        default="am3-bb-serial",
        help="Board family profile (default: am3-bb-serial)",
    )
    p_probe.add_argument(
        "--uart",
        default=None,
        help="Override the profile UART (full /dev path)",
    )
    p_probe.add_argument(
        "--baud",
        type=int,
        default=None,
        help="Override the profile baud rate",
    )
    p_probe.add_argument("--user", default="root", help="SSH user (default: root)")
    p_probe.add_argument("--timeout", type=float, default=15.0)
    _add_format_args(p_probe)
    _add_password_args(p_probe)
    p_probe.set_defaults(func=_run_probe_chain)

    # --- fpga regdump -----------------------------------------------------
    p_fpga = live_sub.add_parser(
        "fpga",
        help="FPGA register dump (bitstream-aware)",
        description=(
            "Bitstream-aware FPGA register dump over SSH. Wraps "
            "`dcent asic fpga-regs` with multi-base awareness — "
            "Braiins s9io exposes 3 sub-cores at distinct AXI bases."
        ),
    )
    fpga_sub = p_fpga.add_subparsers(dest="fpga_command", required=False)
    p_dump = fpga_sub.add_parser(
        "regdump",
        help="Dump all known FPGA registers for the chosen bitstream",
        description=(
            "Walk every base in the bitstream profile and dump the "
            "canonical register table at each. READ-only — every "
            "issued command is `devmem 0xADDR 32` (no write form)."
        ),
    )
    p_dump.add_argument("ip", help="Target miner IP")
    p_dump.add_argument(
        "--bitstream",
        choices=fpga_regdump.list_bitstreams(),
        default="stock",
        help="Bitstream variant (default: stock)",
    )
    p_dump.add_argument("--user", default="root", help="SSH user (default: root)")
    p_dump.add_argument("--timeout", type=float, default=10.0)
    _add_format_args(p_dump)
    _add_password_args(p_dump)
    p_dump.set_defaults(func=_run_fpga_regdump)
    p_fpga.set_defaults(func=_run_fpga_help)

    p.set_defaults(func=_run_help)


def _add_password_args(parser: argparse.ArgumentParser) -> None:
    """Same password resolution surface used by `dcent ssh`."""
    parser.add_argument("--password", default=None,
                        help="SSH password (explicit; overrides others)")
    parser.add_argument("--password-file", default=None,
                        help="Path to file whose first line is the password")
    parser.add_argument("--credentials-key", default=None,
                        help="Lookup key in ~/.dcent/credentials.json")


def _parse_int(s: str) -> int:
    """argparse type for hex/dec ints. Accepts ``0x...`` or decimal."""
    return int(s, 0)


# ---------------------------------------------------------------------------
# Help fallbacks
# ---------------------------------------------------------------------------


def _run_help(args: argparse.Namespace) -> None:
    print(
        "dcent live — live-hardware-as-a-debugger trio (mostly READ-only).\n"
        "\n"
        "Subcommands:\n"
        "  devmem peek <ip> <addr>          read memory address via devmem\n"
        "  devmem poke <ip> <addr> <value>  WRITE memory address (DESTRUCTIVE)\n"
        "  probe-chain <ip> --chain <n>     send GetAddress to chain UART\n"
        "  fpga regdump <ip>                bitstream-aware FPGA register dump\n"
        "\n"
        f"Destructive poke requires {POKE_CONFIRM_FLAG} AND the address\n"
        "must not be in the hardcoded blocklist. The blocklist is final.\n"
        "\n"
        "Run `dcent live <subcommand> --help` for full options.",
        file=sys.stderr,
    )
    sys.exit(2)


def _run_devmem_help(args: argparse.Namespace) -> None:
    print(
        "dcent live devmem — peek/poke memory-mapped regions.\n"
        "\n"
        "Subcommands:\n"
        "  peek <ip> <addr> [--width 32]                 READ (safe)\n"
        f"  poke <ip> <addr> <value> {POKE_CONFIRM_FLAG} WRITE (destructive)\n",
        file=sys.stderr,
    )
    sys.exit(2)


def _run_fpga_help(args: argparse.Namespace) -> None:
    print(
        "dcent live fpga — bitstream-aware FPGA register dump.\n"
        "\n"
        "Subcommands:\n"
        "  regdump <ip> [--bitstream stock|braiins|dcent]\n",
        file=sys.stderr,
    )
    sys.exit(2)


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def _run_devmem_peek(args: argparse.Namespace) -> None:
    password = resolve_password(args)
    result = devmem.peek_sync(
        args.ip,
        args.address,
        width=args.width,
        user=args.user,
        password=password,
        timeout=args.timeout,
    )
    fmt = _resolve_format(args)
    if fmt == "json":
        print(json.dumps(result.as_dict(), indent=2, default=str))
        return
    if fmt == "csv":
        _emit_csv_rows(
            [{
                "target": result.target,
                "user": result.user,
                "address": result.address_hex,
                "width": result.width,
                "value": result.value_hex or "",
                "error": result.error or "",
            }],
            ["target", "user", "address", "width", "value", "error"],
        )
        return
    _print_peek_table(result)


def _print_peek_table(result: devmem.PeekResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    print(f"\ndevmem peek {result.target} (user={result.user}):")
    print(f"  address  : {result.address_hex}")
    print(f"  width    : {result.width} bits")
    if result.error:
        print(f"  ERROR    : {result.error}")
        return
    print(f"  value    : {result.value_hex}")
    if result.raw_output:
        print(f"  raw      : {result.raw_output.strip()!r}")


def _run_devmem_poke(args: argparse.Namespace) -> None:
    """Run the destructive poke after double-gating.

    Gate 1 (operator flag) is enforced HERE — if the operator did not
    pass --yes-i-know-what-im-doing, we exit with code 2 and refuse to
    even contact the target. Gate 2 (dangerous-address blocklist) is
    enforced inside :func:`devmem.poke`; we surface its refusal in the
    output result and exit with code 3.
    """
    confirmed = bool(getattr(args, "yes_i_know_what_im_doing", False))
    password = resolve_password(args)
    fmt = _resolve_format(args)

    # Gate 1 happens up-front so we never even contact the target
    # without the explicit flag. The engine ALSO checks this, but the
    # CLI does the early exit to make the contract obvious.
    if not confirmed:
        msg = (
            f"refusing destructive poke: {POKE_CONFIRM_FLAG} is required. "
            "No shorter alias is accepted."
        )
        if fmt == "json":
            print(json.dumps(
                {"refused": True, "refusal_reason": msg},
                indent=2,
            ))
        elif fmt == "csv":
            _emit_csv_rows(
                [{"refused": "True", "refusal_reason": msg}],
                ["refused", "refusal_reason"],
            )
        else:
            print(msg, file=sys.stderr)
        sys.exit(2)

    result = devmem.poke_sync(
        args.ip,
        args.address,
        args.value,
        width=args.width,
        user=args.user,
        password=password,
        timeout=args.timeout,
        confirmed=confirmed,
    )

    if fmt == "json":
        print(json.dumps(result.as_dict(), indent=2, default=str))
    elif fmt == "csv":
        _emit_csv_rows(
            [{
                "target": result.target,
                "user": result.user,
                "address": result.address_hex,
                "width": result.width,
                "value": result.value_written_hex,
                "refused": result.refused,
                "refusal_reason": result.refusal_reason or "",
                "error": result.error or "",
            }],
            ["target", "user", "address", "width", "value",
             "refused", "refusal_reason", "error"],
        )
    else:
        _print_poke_table(result)

    if result.refused:
        sys.exit(3)
    if result.error:
        sys.exit(4)


def _print_poke_table(result: devmem.PokeResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    print(f"\ndevmem poke {result.target} (user={result.user}):")
    print(f"  address  : {result.address_hex}")
    print(f"  width    : {result.width} bits")
    print(f"  value    : {result.value_written_hex}")
    if result.refused:
        print(f"  REFUSED  : {result.refusal_reason}")
        return
    if result.error:
        print(f"  ERROR    : {result.error}")
        return
    print("  WRITTEN  : ok")
    if result.raw_output:
        print(f"  raw      : {result.raw_output.strip()!r}")


def _run_probe_chain(args: argparse.Namespace) -> None:
    password = resolve_password(args)
    try:
        result = probe_chain.probe_chain_sync(
            args.ip,
            args.chain,
            profile=args.profile,
            user=args.user,
            password=password,
            uart=args.uart,
            baud=args.baud,
            timeout=args.timeout,
        )
    except KeyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)

    fmt = _resolve_format(args)
    if fmt == "json":
        print(json.dumps(result.as_dict(), indent=2, default=str))
        return
    if fmt == "csv":
        if result.error or not result.responses:
            _emit_csv_rows(
                [{
                    "target": result.target,
                    "user": result.user,
                    "profile": result.profile,
                    "chain": result.chain,
                    "uart": result.uart,
                    "baud": result.baud,
                    "index": "",
                    "chip_id": "",
                    "address": "",
                    "raw": "",
                    "error": result.error or "",
                }],
                ["target", "user", "profile", "chain", "uart", "baud",
                 "index", "chip_id", "address", "raw", "error"],
            )
            return
        rows = []
        for i, r in enumerate(result.responses):
            rows.append({
                "target": result.target,
                "user": result.user,
                "profile": result.profile,
                "chain": result.chain,
                "uart": result.uart,
                "baud": result.baud,
                "index": i,
                "chip_id": f"0x{r.chip_id:04X}",
                "address": f"0x{r.address:02X}",
                "raw": r.raw_hex,
                "error": "",
            })
        _emit_csv_rows(
            rows,
            ["target", "user", "profile", "chain", "uart", "baud",
             "index", "chip_id", "address", "raw", "error"],
        )
        return
    _print_probe_table(result)


def _print_probe_table(result: probe_chain.ChainProbeResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    print(
        f"\nprobe-chain {result.target} (user={result.user}) "
        f"profile={result.profile} chain={result.chain}:"
    )
    print(f"  uart       : {result.uart}")
    print(f"  baud       : {result.baud}")
    if result.command_issued:
        print(f"  command    : {result.command_issued}")
    if result.error:
        print(f"  ERROR      : {result.error}")
        return
    print(f"  chips seen : {result.chips_seen}")
    for i, r in enumerate(result.responses):
        print(f"    [{i:>3d}] chip_id=0x{r.chip_id:04X}  addr=0x{r.address:02X}  raw={r.raw_hex}")


def _run_fpga_regdump(args: argparse.Namespace) -> None:
    password = resolve_password(args)
    try:
        result = fpga_regdump.regdump_sync(
            args.ip,
            bitstream=args.bitstream,
            user=args.user,
            password=password,
            timeout=args.timeout,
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
        for base in result.bases:
            for r in base.registers:
                rows.append({
                    "target": result.target,
                    "user": result.user,
                    "bitstream": result.bitstream,
                    "axi_base": base.base_hex,
                    "offset": r.offset_hex,
                    "name": r.name,
                    "value": r.value_hex or "",
                    "decoded": "" if r.error else _short_decoded(r.decoded or {}),
                    "error": r.error or "",
                })
        _emit_csv_rows(
            rows,
            ["target", "user", "bitstream", "axi_base", "offset",
             "name", "value", "decoded", "error"],
        )
        return
    _print_regdump_table(result)


def _print_regdump_table(result: fpga_regdump.FpgaRegDumpResult) -> None:
    if result.notes:
        print("notes:")
        for n in result.notes:
            print(f"  - {n}")
    print(
        f"\nfpga regdump {result.target} (user={result.user}) "
        f"bitstream={result.bitstream}:"
    )
    for base in result.bases:
        print(f"\n  AXI base {base.base_hex}:")
        for n in base.notes:
            print(f"    note: {n}")
        fmt = "    {ofs:<7} {name:<28} {val:<12} {extra}"
        print(fmt.format(ofs="OFFSET", name="NAME", val="VALUE", extra="DECODED / ERR"))
        print(fmt.format(ofs="------", name="----", val="-----", extra="-------------"))
        for r in base.registers:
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
    parts = [f"{k}={v}" for k, v in decoded.items()]
    s = ", ".join(parts)
    return s if len(s) <= 64 else s[:61] + "..."
