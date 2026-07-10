# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""nvs command - ESP32 NVS partition dump and key reader.

Two subcommands:
- `nvs dump <port>` — read NVS partition over USB serial and parse all
  key-value pairs.
- `nvs read <port> --key K` — read a specific key.

Both call esptool over USB serial to read the flash partition, so they
are target-contacting commands (the target being the locally-attached
ESP32 over USB).

`nvs dump`:
- entries_decoded — flash read + at least one entry parsed.
- partition_empty — flash read but no entries (empty or corrupt).
- partition_unreadable — esptool / flash read failed.
- raw_dumped — `--raw` mode; bytes returned without parsing.
- dry_run_ready — `--dry-run/--plan` only.

`nvs read`:
- key_found — key present at least once.
- key_not_found — flash read but key not present.
- partition_unreadable — esptool / flash read failed.
- dry_run_ready — `--dry-run/--plan` only.

Proof scope:
- not_target_contacted (dry-run).
- target_observed (flash read succeeded; structured output emitted).
- target_unreachable (esptool failed).

Note: NVS values reflect the flash state at the moment of read; values
can change as the firmware writes new keys between reads.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import struct
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table


NVS_DEFAULT_OFFSET = 0x9000
NVS_DEFAULT_SIZE = 0x6000
NVS_ENTRY_SIZE = 32

NVS_TYPES = {
    0x00: "empty",
    0x01: "u8",
    0x02: "u16",
    0x04: "u32",
    0x08: "i8",
    0x11: "i16",
    0x12: "i32",
    0x15: "str",
    0x18: "blob",
    0x21: "str (chunk)",
    0x41: "blob (chunk)",
    0x42: "blob_data",
    0x48: "blob_idx",
}


# --- nvs dump ---
NVS_DUMP_STATE_DRY_RUN_READY = "dry_run_ready"
NVS_DUMP_STATE_ENTRIES_DECODED = "entries_decoded"
NVS_DUMP_STATE_PARTITION_EMPTY = "partition_empty"
NVS_DUMP_STATE_PARTITION_UNREADABLE = "partition_unreadable"
NVS_DUMP_STATE_RAW_DUMPED = "raw_dumped"

# --- nvs read ---
NVS_READ_STATE_DRY_RUN_READY = "dry_run_ready"
NVS_READ_STATE_KEY_FOUND = "key_found"
NVS_READ_STATE_KEY_NOT_FOUND = "key_not_found"
NVS_READ_STATE_PARTITION_UNREADABLE = "partition_unreadable"

NVS_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
NVS_PROOF_TARGET_OBSERVED = "target_observed"
NVS_PROOF_TARGET_UNREACHABLE = "target_unreachable"

NVS_OBSERVATION_CAVEAT = (
    "NVS values reflect the flash state at the moment of read; values can "
    "change as the firmware writes new keys between reads"
)


_DUMP_FIELDNAMES = (
    "port",
    "success",
    "nvs_dump_state",
    "proof_ladder_state",
    "proof_scope",
    "entries_count",
    "partition_offset",
    "partition_size",
    "raw_bytes_count",
    "detail",
)

_READ_FIELDNAMES = (
    "port",
    "success",
    "nvs_read_state",
    "proof_ladder_state",
    "proof_scope",
    "key",
    "matches_count",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "nvs",
        help="ESP32 NVS partition dump/read",
        description=(
            "ESP32 NVS partition operations over USB serial. `nvs dump` "
            "reports entries_decoded / partition_empty / partition_unreadable "
            "/ raw_dumped / dry_run_ready. `nvs read` reports key_found / "
            "key_not_found / partition_unreadable / dry_run_ready. Proof "
            "scope target_observed / target_unreachable / not_target_contacted."
        ),
    )
    sub = p.add_subparsers(dest="nvs_action", help="NVS action")

    dump_p = sub.add_parser("dump", help="Dump all NVS key-value pairs")
    dump_p.add_argument("port", help="Serial port (e.g., COM3, /dev/ttyUSB0)")
    dump_p.add_argument(
        "--offset", type=lambda x: int(x, 0), default=NVS_DEFAULT_OFFSET,
        help=f"NVS partition offset (default: 0x{NVS_DEFAULT_OFFSET:X})",
    )
    dump_p.add_argument(
        "--size", type=lambda x: int(x, 0), default=NVS_DEFAULT_SIZE,
        help=f"NVS partition size (default: 0x{NVS_DEFAULT_SIZE:X})",
    )
    dump_p.add_argument("--baud", "-b", type=int, default=460800, help="Baud rate (default: 460800)")
    dump_p.add_argument("--raw", action="store_true", help="Output raw hex dump instead of parsed table")
    dump_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not contact USB serial port",
    )
    dump_p.set_defaults(func=run_dump)

    read_p = sub.add_parser("read", help="Read a specific NVS key")
    read_p.add_argument("port", help="Serial port (e.g., COM3, /dev/ttyUSB0)")
    read_p.add_argument("--key", "-k", required=True, help="Key name to read")
    read_p.add_argument(
        "--offset", type=lambda x: int(x, 0), default=NVS_DEFAULT_OFFSET,
        help=f"NVS partition offset (default: 0x{NVS_DEFAULT_OFFSET:X})",
    )
    read_p.add_argument(
        "--size", type=lambda x: int(x, 0), default=NVS_DEFAULT_SIZE,
        help=f"NVS partition size (default: 0x{NVS_DEFAULT_SIZE:X})",
    )
    read_p.add_argument("--baud", "-b", type=int, default=460800, help="Baud rate (default: 460800)")
    read_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not contact USB serial port",
    )
    read_p.set_defaults(func=run_read)


def _read_nvs_partition(port: str, offset: int, size: int, baud: int, console: Console) -> bytes | None:
    try:
        import esptool
    except ImportError:
        console.print(
            "[red]esptool is required for NVS operations.[/red]\n"
            "Install it from the source checkout with: [bold]pip install -e \".[esp]\"[/bold]"
        )
        return None

    import tempfile
    import os

    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tmp:
        tmp_path = tmp.name

    try:
        console.print(f"[dim]Reading NVS partition from {port} (offset=0x{offset:X}, size=0x{size:X})...[/dim]")
        esptool_args = [
            "--port", port,
            "--baud", str(baud),
            "read_flash",
            str(offset),
            str(size),
            tmp_path,
        ]
        esptool.main(esptool_args)
        data = Path(tmp_path).read_bytes()
        console.print(f"[green]Read {len(data)} bytes from flash[/green]\n")
        return data
    except Exception as e:
        console.print(f"[red]Failed to read NVS partition: {e}[/red]")
        return None
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _parse_nvs_entries(data: bytes) -> list[dict]:
    entries = []
    current_namespace = "default"

    page_size = 4096
    entry_start_offset = 64

    for page_idx in range(len(data) // page_size):
        page_offset = page_idx * page_size
        page_data = data[page_offset:page_offset + page_size]

        if len(page_data) < page_size:
            break

        page_state = struct.unpack_from("<I", page_data, 0)[0]
        if page_state == 0xFFFFFFFF:
            continue

        offset = entry_start_offset
        while offset + NVS_ENTRY_SIZE <= page_size:
            entry = page_data[offset:offset + NVS_ENTRY_SIZE]

            ns_idx = entry[0]
            etype = entry[1]
            span = entry[2]
            chunk_idx = entry[3]

            if etype == 0xFF or (ns_idx == 0xFF and etype == 0xFF):
                offset += NVS_ENTRY_SIZE
                continue

            key_bytes = entry[8:24]
            key = key_bytes.split(b"\x00", 1)[0].decode("ascii", errors="replace")

            if not key:
                offset += NVS_ENTRY_SIZE
                continue

            data_bytes = entry[24:32]

            # Namespace entries (ns_idx == 0) define the current namespace for
            # subsequent entries. Detect them first so blob-index or other etypes
            # with ns_idx == 0 don't get mis-classified.
            if ns_idx == 0:
                current_namespace = key
                type_name = "namespace"
                entries.append({
                    "namespace": "",
                    "key": key,
                    "type": type_name,
                    "value": "",
                    "ns_idx": ns_idx,
                })
                offset += max(1, span) * NVS_ENTRY_SIZE
                continue

            type_name = NVS_TYPES.get(etype, f"0x{etype:02X}")

            value = ""
            if etype == 0x01:
                value = str(struct.unpack_from("<B", data_bytes, 0)[0])
            elif etype == 0x02:
                value = str(struct.unpack_from("<H", data_bytes, 0)[0])
            elif etype == 0x04:
                value = str(struct.unpack_from("<I", data_bytes, 0)[0])
            elif etype == 0x08:
                value = str(struct.unpack_from("<b", data_bytes, 0)[0])
            elif etype == 0x11:
                value = str(struct.unpack_from("<h", data_bytes, 0)[0])
            elif etype == 0x12:
                value = str(struct.unpack_from("<i", data_bytes, 0)[0])
            elif etype in (0x15, 0x21):
                str_size = struct.unpack_from("<H", data_bytes, 0)[0]
                if span > 1:
                    str_data = page_data[offset + NVS_ENTRY_SIZE:offset + span * NVS_ENTRY_SIZE]
                    value = str_data[:str_size].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                else:
                    value = "(empty)"
            elif etype in (0x18, 0x41, 0x42):
                blob_size = struct.unpack_from("<H", data_bytes, 0)[0]
                if span > 1:
                    blob_data = page_data[offset + NVS_ENTRY_SIZE:offset + span * NVS_ENTRY_SIZE]
                    value = blob_data[:blob_size].hex()
                else:
                    value = f"({blob_size} bytes)"
            elif etype == 0x48:
                value = "(blob index)"

            entries.append({
                "namespace": current_namespace if ns_idx != 0 else "",
                "key": key,
                "type": type_name,
                "value": value,
                "ns_idx": ns_idx,
            })

            offset += max(1, span) * NVS_ENTRY_SIZE

    return entries


def _hex_dump_lines(data: bytes, bytes_per_line: int = 16) -> list[str]:
    lines = []
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i:i + bytes_per_line]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08X}  {hex_part:<{bytes_per_line * 3}}  {ascii_part}")
    return lines


# ---------------------------------------------------------------------------
# nvs dump
# ---------------------------------------------------------------------------


def _dump_row(
    *,
    port: str,
    success: bool,
    nvs_dump_state: str,
    proof_scope: str,
    entries_count: int,
    partition_offset: int,
    partition_size: int,
    raw_bytes_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "port": port,
        "success": success,
        "nvs_dump_state": nvs_dump_state,
        "proof_ladder_state": nvs_dump_state,
        "proof_scope": proof_scope,
        "entries_count": entries_count,
        "partition_offset": f"0x{partition_offset:X}",
        "partition_size": f"0x{partition_size:X}",
        "raw_bytes_count": raw_bytes_count,
        "detail": detail,
    }


def _print_dump_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    entries: list[dict] | None = None,
    raw_lines: list[str] | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if entries is not None:
            envelope["result"]["entries"] = entries
        if raw_lines is not None:
            envelope["result"]["raw_lines"] = raw_lines
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_DUMP_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    state = row["nvs_dump_state"]
    if state == NVS_DUMP_STATE_DRY_RUN_READY:
        console.print(f"  {row['port']}: [yellow]{state}[/yellow] - {row['detail']}")
        return
    if state == NVS_DUMP_STATE_PARTITION_UNREADABLE:
        console.print(f"[red]{row['detail']}[/red]")
        return
    if state == NVS_DUMP_STATE_RAW_DUMPED and raw_lines is not None:
        console.print("[bold cyan]NVS Raw Hex Dump[/bold cyan]\n")
        for line in raw_lines:
            console.print(f"[dim]{line[:8]}[/dim]  {line[10:]}")
        return
    if state == NVS_DUMP_STATE_PARTITION_EMPTY:
        console.print("[yellow]No NVS entries found. Partition may be empty or corrupt.[/yellow]")
        return
    table = Table(title="NVS Partition Contents", show_lines=False)
    table.add_column("Namespace", style="cyan", no_wrap=True)
    table.add_column("Key", style="bold")
    table.add_column("Type", style="dim")
    table.add_column("Value", overflow="fold")
    current_ns = ""
    for entry in (entries or []):
        if entry["ns_idx"] == 0:
            current_ns = entry["key"]
            continue
        ns_display = entry["namespace"] if entry["namespace"] != current_ns else ""
        if entry["namespace"] != "":
            current_ns = entry["namespace"]
            ns_display = entry["namespace"]
        table.add_row(ns_display, entry["key"], entry["type"], entry["value"])
    console.print(table)
    console.print(f"\n[dim]{row['entries_count']} entries total[/dim]")


def run_dump(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)

    if dry_run:
        row = _dump_row(
            port=args.port,
            success=True,
            nvs_dump_state=NVS_DUMP_STATE_DRY_RUN_READY,
            proof_scope=NVS_PROOF_NOT_TARGET_CONTACTED,
            entries_count=0,
            partition_offset=args.offset,
            partition_size=args.size,
            raw_bytes_count=0,
            detail=(
                f"Plan only; would read NVS partition from {args.port} via "
                f"esptool (offset=0x{args.offset:X}, size=0x{args.size:X}). "
                f"No USB serial contact. Caveat on execute: {NVS_OBSERVATION_CAVEAT}."
            ),
        )
        _print_dump_envelope(console, fmt=fmt, row=row)
        return

    data = _read_nvs_partition(args.port, args.offset, args.size, args.baud, console)
    if data is None:
        row = _dump_row(
            port=args.port,
            success=False,
            nvs_dump_state=NVS_DUMP_STATE_PARTITION_UNREADABLE,
            proof_scope=NVS_PROOF_TARGET_UNREACHABLE,
            entries_count=0,
            partition_offset=args.offset,
            partition_size=args.size,
            raw_bytes_count=0,
            detail=f"Failed to read NVS partition from {args.port}",
        )
        _print_dump_envelope(console, fmt=fmt, row=row)
        sys.exit(1)

    if args.raw:
        raw_lines = _hex_dump_lines(data)
        row = _dump_row(
            port=args.port,
            success=True,
            nvs_dump_state=NVS_DUMP_STATE_RAW_DUMPED,
            proof_scope=NVS_PROOF_TARGET_OBSERVED,
            entries_count=0,
            partition_offset=args.offset,
            partition_size=args.size,
            raw_bytes_count=len(data),
            detail=(
                f"Raw dump of {len(data)} bytes; partition not parsed. "
                f"Caveat: {NVS_OBSERVATION_CAVEAT}."
            ),
        )
        _print_dump_envelope(console, fmt=fmt, row=row, raw_lines=raw_lines)
        return

    entries = _parse_nvs_entries(data)
    if not entries:
        row = _dump_row(
            port=args.port,
            success=False,
            nvs_dump_state=NVS_DUMP_STATE_PARTITION_EMPTY,
            proof_scope=NVS_PROOF_TARGET_OBSERVED,
            entries_count=0,
            partition_offset=args.offset,
            partition_size=args.size,
            raw_bytes_count=len(data),
            detail=(
                f"NVS partition read ({len(data)} bytes) but no entries parsed; "
                "partition may be empty or corrupt."
            ),
        )
        _print_dump_envelope(console, fmt=fmt, row=row, entries=[])
        return

    row = _dump_row(
        port=args.port,
        success=True,
        nvs_dump_state=NVS_DUMP_STATE_ENTRIES_DECODED,
        proof_scope=NVS_PROOF_TARGET_OBSERVED,
        entries_count=len(entries),
        partition_offset=args.offset,
        partition_size=args.size,
        raw_bytes_count=len(data),
        detail=(
            f"Decoded {len(entries)} NVS entries from {len(data)} bytes. "
            f"Caveat: {NVS_OBSERVATION_CAVEAT}."
        ),
    )
    _print_dump_envelope(console, fmt=fmt, row=row, entries=entries)


# ---------------------------------------------------------------------------
# nvs read
# ---------------------------------------------------------------------------


def _read_row(
    *,
    port: str,
    success: bool,
    nvs_read_state: str,
    proof_scope: str,
    key: str,
    matches_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "port": port,
        "success": success,
        "nvs_read_state": nvs_read_state,
        "proof_ladder_state": nvs_read_state,
        "proof_scope": proof_scope,
        "key": key,
        "matches_count": matches_count,
        "detail": detail,
    }


def _print_read_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    matches: list[dict] | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if matches is not None:
            envelope["result"]["matches"] = matches
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_READ_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    state = row["nvs_read_state"]
    if state == NVS_READ_STATE_DRY_RUN_READY:
        console.print(f"  {row['port']}: [yellow]{state}[/yellow] - {row['detail']}")
        return
    if state == NVS_READ_STATE_PARTITION_UNREADABLE:
        console.print(f"[red]{row['detail']}[/red]")
        return
    if state == NVS_READ_STATE_KEY_NOT_FOUND:
        console.print(f"[yellow]Key '{row['key']}' not found in NVS[/yellow]")
        return
    for entry in (matches or []):
        ns = entry["namespace"] or "default"
        console.print(f"[bold]{ns}[/bold]/{entry['key']} ([dim]{entry['type']}[/dim]) = {entry['value']}")


def run_read(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)

    if dry_run:
        row = _read_row(
            port=args.port,
            success=True,
            nvs_read_state=NVS_READ_STATE_DRY_RUN_READY,
            proof_scope=NVS_PROOF_NOT_TARGET_CONTACTED,
            key=args.key,
            matches_count=0,
            detail=(
                f"Plan only; would read NVS partition from {args.port} and "
                f"search for key '{args.key}'. No USB serial contact. "
                f"Caveat on execute: {NVS_OBSERVATION_CAVEAT}."
            ),
        )
        _print_read_envelope(console, fmt=fmt, row=row)
        return

    data = _read_nvs_partition(args.port, args.offset, args.size, args.baud, console)
    if data is None:
        row = _read_row(
            port=args.port,
            success=False,
            nvs_read_state=NVS_READ_STATE_PARTITION_UNREADABLE,
            proof_scope=NVS_PROOF_TARGET_UNREACHABLE,
            key=args.key,
            matches_count=0,
            detail=f"Failed to read NVS partition from {args.port}",
        )
        _print_read_envelope(console, fmt=fmt, row=row)
        sys.exit(1)

    entries = _parse_nvs_entries(data)
    matches = [e for e in entries if e["key"] == args.key and e["ns_idx"] != 0]

    if not matches:
        row = _read_row(
            port=args.port,
            success=False,
            nvs_read_state=NVS_READ_STATE_KEY_NOT_FOUND,
            proof_scope=NVS_PROOF_TARGET_OBSERVED,
            key=args.key,
            matches_count=0,
            detail=(
                f"Key '{args.key}' not present in NVS partition. "
                f"Caveat: {NVS_OBSERVATION_CAVEAT}."
            ),
        )
        _print_read_envelope(console, fmt=fmt, row=row, matches=[])
        sys.exit(1)

    row = _read_row(
        port=args.port,
        success=True,
        nvs_read_state=NVS_READ_STATE_KEY_FOUND,
        proof_scope=NVS_PROOF_TARGET_OBSERVED,
        key=args.key,
        matches_count=len(matches),
        detail=(
            f"Found {len(matches)} match(es) for key '{args.key}'. "
            f"Caveat: {NVS_OBSERVATION_CAVEAT}."
        ),
    )
    _print_read_envelope(console, fmt=fmt, row=row, matches=matches)
