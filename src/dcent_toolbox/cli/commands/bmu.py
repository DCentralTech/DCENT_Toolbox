# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""bmu commands — extract-bmu / verify-bmu.

Read-only inspection of Bitmain BMU containers. NEVER touches the network.
The extract path writes per-partition payload bytes verbatim — encrypted
payloads stay encrypted on disk. The verify path checks signature chain
layer 1 (against bundled bitmain.pub) when miner.pem + miner.pem.sig are
supplied, and reports embedded RSA pubkey well-formedness for every
signed partition unconditionally.

Out of scope:
    - dcent install-bmu — never. BMU upload as install path requires the
      stock FileParser binary, daemonc on 127.0.0.1:22322 (carries the
      daemons:22322 privesc per
      ), and 4 different
      RSA keys. DCENT_OS install path is the sysupgrade tarball flow.
    - AES decrypt of encrypted payloads — out of scope.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.bmu import (
    DEFAULT_THRESHOLD_K,
    extract_bmu,
    parse_bmu,
    verify_bmu,
)
from dcent_toolbox.bmu.decrypt_s21 import (
    AMLSECU_MAGIC,
    AmlsecuParseError,
    extract_payload_section,
    extract_rsa_wrap_section,
    parse_amlsecu,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register both ``extract-bmu`` and ``verify-bmu`` top-level commands.

    Two separate top-level subcommands per the B5 spec; we share this
    register function but emit two parsers so ``dcent extract-bmu ...``
    and ``dcent verify-bmu ...`` both work.
    """
    # === extract-bmu ===============================================
    ep = subparsers.add_parser(
        "extract-bmu",
        help="Extract Bitmain BMU container partitions to a directory (read-only)",
        description=(
            "Parse a Bitmain BMU firmware container and write each "
            "partition payload to <output-dir>/<variant_name>.bin. This "
            "is read-only inspection — payloads are written verbatim, "
            "encrypted payloads stay encrypted, and no network or device "
            "contact happens."
        ),
    )
    ep.add_argument("bmu_path", help="Path to the .bmu container")
    ep.add_argument(
        "--output-dir",
        "-o",
        default=None,
        help="Output directory (default: <bmu>.extracted/ next to the BMU)",
    )
    ep.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    ep.set_defaults(func=run_extract)

    # === verify-bmu ================================================
    vp = subparsers.add_parser(
        "verify-bmu",
        help="Verify Bitmain BMU OR VNish .SIG signature chain (read-only)",
        description=(
            "Verify a firmware signature chain. Auto-detects between two "
            "schemes:\n"
            "  - rsa2048: Bitmain BMU container (0xABABABAB magic). Layer 1 "
            "(bitmain.pub -> miner.pem) checked when --miner-pem and "
            "--miner-pem-sig are supplied; embedded 0x2601 RSA-2048 PEMs "
            "always parse-checked. AES-encrypted payloads NOT decrypted.\n"
            "  - ecdsa_p256_4x: VNish 256-byte .SIG file = 4 raw r||s "
            "P-256 signatures, k-of-4 threshold. Per RE2 "
            "MINER_BINARY_ANALYSIS.md §4. Pubkey extraction is RE Round 3 "
            "blocked — until that lands, this path raises NotImplementedError.\n"
            "No network."
        ),
    )
    vp.add_argument("bmu_path", help="Path to the .bmu container or .SIG file")
    vp.add_argument(
        "--scheme",
        choices=("rsa2048", "ecdsa_p256_4x", "auto"),
        default="auto",
        help=(
            "Force a signature scheme rather than auto-detecting. "
            "Default: auto (BMU magic 0xABABABAB -> rsa2048; 256-byte file "
            "with 4 valid P-256 (r,s) pairs -> ecdsa_p256_4x)."
        ),
    )
    vp.add_argument(
        "--miner-pem",
        default=None,
        help=(
            "[rsa2048 only] Optional miner.pem (extracted from the BMU "
            "by FileParser or an equivalent offline extractor) for layer 1."
        ),
    )
    vp.add_argument(
        "--miner-pem-sig",
        default=None,
        help="[rsa2048 only] Optional miner.pem.sig for layer 1 verification.",
    )
    vp.add_argument(
        "--payload",
        default=None,
        help=(
            "[ecdsa_p256_4x only] Path to the signed payload (UIMAGE, "
            "update.image.gz, MINER.BTM, devicetree.dtb). Its SHA-256 is "
            "verified against the 4 ECDSA signatures."
        ),
    )
    vp.add_argument(
        "-k",
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD_K,
        help=(
            "[ecdsa_p256_4x only] Minimum number of valid (sig, key) pairs "
            f"required to PASS. Default: {DEFAULT_THRESHOLD_K} of 4. "
            "Must be in [1, 4]."
        ),
    )
    vp.add_argument(
        "--miner-type",
        default=None,
        help=(
            "[single_bmu only] Expected miner-type string (e.g. "
            "'Antminer S19 Pro'). Its CityHash64 is checked against the "
            "inner-BMU header; a mismatch FAILS CLOSED (cross-model "
            "firmware). Also cross-checked against DCENT's SKU->chip catalog."
        ),
    )
    vp.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    vp.set_defaults(func=run_verify)

    # === decrypt-bmu-s21 ===========================================
    # W15.E4 — S21 BMU AMLSECU! container parser (extract-only).
    #
    # Parses the AMLSECU! header + section table and reports metadata
    # + payload size. CANNOT decrypt without operator-supplied RSA
    # private key (Bitmain holds it). Decryption does NOT enable an
    # AMLCtrl install path — control-board-swap remains canonical
    # per docs/security/AMLCTRL_BOUNDARY.md.
    dp = subparsers.add_parser(
        "decrypt-bmu-s21",
        help=(
            "Parse S21 BMU AMLSECU! container (extract-only, requires "
            "explicit acknowledgement)"
        ),
        description=(
            "Parse a stock S21 BMU container in the AMLSECU! Amlogic "
            "secure-boot format. This tool only PARSES container "
            "structure (header + RSA-OAEP wrap offsets + AES-CBC "
            "payload offsets). It cannot decrypt without an "
            "operator-supplied RSA private key (Bitmain holds the key; "
            "this repo does not bundle it). No network or device "
            "contact happens.\n\n"
            "Decryption does NOT enable an AMLCtrl install path — "
            "control-board-swap to am3-bb remains the canonical "
            "install per docs/security/AMLCTRL_BOUNDARY.md."
        ),
    )
    dp.add_argument("bmu_path", help="Path to the S21 .bmu (AMLSECU! container)")
    dp.add_argument(
        "--i-acknowledge-aml-extract-only",
        dest="acknowledged_extract_only",
        action="store_true",
        default=False,
        help=(
            "Required gate flag. Acknowledges that this subcommand "
            "parses container structure only, does not decrypt without "
            "an operator-supplied RSA private key, and does not enable "
            "an AMLCtrl install path."
        ),
    )
    dp.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    dp.set_defaults(func=run_decrypt_s21)


def run_extract(args: argparse.Namespace) -> None:
    console = Console()
    bmu_path = Path(args.bmu_path).expanduser()
    if not bmu_path.is_file():
        console.print(f"[red]ERROR:[/red] BMU file not found: {bmu_path}")
        sys.exit(2)

    if args.output_dir:
        out_dir = Path(args.output_dir).expanduser()
    else:
        out_dir = bmu_path.with_suffix(bmu_path.suffix + ".extracted")

    container = parse_bmu(bmu_path)
    written = extract_bmu(bmu_path, out_dir)

    if getattr(args, "output_format", "table") == "json":
        out = {
            "bmu_path": str(bmu_path),
            "output_dir": str(out_dir),
            "device_contact": "none",
            "header": {
                "magic": f"0x{container.header.magic:08X}",
                "version": container.header.version,
                "header_len": container.header.header_len,
                "part_count": container.header.part_count,
                "data_start": f"0x{container.header.data_start:08X}",
                "timestamp": container.header.timestamp,
                "filename": container.header.filename,
            },
            "partitions": [
                {
                    "index": p.index,
                    "variant_name": p.variant_name,
                    "hw_version": p.hw_version,
                    "bmu_offset": f"0x{p.bmu_offset:08X}",
                    "part_size": p.part_size,
                    "filename": p.filename,
                    "is_signed": p.is_signed,
                }
                for p in container.partitions
            ],
            "extracted_files": [str(f) for f in written],
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return

    table = Table(title=f"BMU partitions in {bmu_path.name}")
    table.add_column("#")
    table.add_column("Variant")
    table.add_column("HW")
    table.add_column("Offset", justify="right")
    table.add_column("Size", justify="right")
    table.add_column("Signed")
    table.add_column("Output", overflow="fold")
    for p, f in zip(container.partitions, written + [None] * len(container.partitions)):
        table.add_row(
            str(p.index),
            p.variant_name or "-",
            p.hw_version or "-",
            f"0x{p.bmu_offset:08X}",
            f"{p.part_size:>11,}",
            "Y" if p.is_signed else "n",
            (str(f) if f is not None else "-"),
        )
    console.print(table)
    console.print(f"[green]Wrote {len(written)} partitions to[/green] {out_dir}")


def run_verify(args: argparse.Namespace) -> None:
    console = Console()
    bmu_path = Path(args.bmu_path).expanduser()
    if not bmu_path.is_file():
        console.print(f"[red]ERROR:[/red] file not found: {bmu_path}")
        sys.exit(2)

    miner_pem = Path(args.miner_pem).expanduser() if args.miner_pem else None
    miner_pem_sig = Path(args.miner_pem_sig).expanduser() if args.miner_pem_sig else None
    payload = Path(args.payload).expanduser() if getattr(args, "payload", None) else None
    scheme = getattr(args, "scheme", "auto")
    threshold = getattr(args, "threshold", DEFAULT_THRESHOLD_K)
    miner_type = getattr(args, "miner_type", None)

    if not (1 <= threshold <= 4):
        console.print(
            f"[red]ERROR:[/red] --threshold must be in [1, 4], got {threshold}"
        )
        sys.exit(2)

    try:
        report = verify_bmu(
            bmu_path,
            miner_pem_path=miner_pem,
            miner_pem_sig_path=miner_pem_sig,
            scheme=scheme,
            payload_path=payload,
            threshold_k=threshold,
            miner_type=miner_type,
        )
    except NotImplementedError as exc:
        # ECDSA path with no extracted pubkeys: surface clearly.
        if getattr(args, "output_format", "table") == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "BLOCKED_R3_PUBKEYS",
                        "scheme": "ecdsa_p256_4x",
                        "detail": str(exc),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[yellow]BLOCKED:[/yellow] {exc}")
        sys.exit(3)
    except ValueError as exc:
        if getattr(args, "output_format", "table") == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "FAIL_DETECT",
                        "detail": str(exc),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]ERROR:[/red] {exc}")
        sys.exit(2)

    if getattr(args, "output_format", "table") == "json":
        out: dict[str, Any] = {
            "bmu_path": str(report.bmu_path),
            "device_contact": "none",
            "overall": report.overall_status(),
            "scheme": report.scheme,
            "layer1": {
                "root_pubkey_loaded": report.layer1_root_pubkey_loaded,
                "miner_pem_supplied": report.layer1_miner_pem_supplied,
                "miner_pem_sig_supplied": report.layer1_miner_pem_signature_supplied,
                "verified": report.layer1_verified,
                "detail": report.layer1_detail,
            },
            "payloads": [
                {
                    "name": pv.name,
                    "embedded_pubkey_well_formed": pv.embedded_pubkey_well_formed,
                    "embedded_pubkey_bits": pv.embedded_pubkey_bits,
                    "embedded_pubkey_exponent": pv.embedded_pubkey_exponent,
                    "payload_signature_verified": pv.payload_signature_verified,
                    "detail": pv.detail,
                }
                for pv in report.payload_verifications
            ],
            "ecdsa": [
                {
                    "payload_name": ev.payload_name,
                    "sig_file_path": str(ev.sig_file_path) if ev.sig_file_path else None,
                    "threshold_k": ev.threshold_k,
                    "pubkey_count": ev.pubkey_count,
                    "valid_count": ev.valid_count,
                    "passed": ev.passed,
                    "detail": ev.detail,
                }
                for ev in report.ecdsa_verifications
            ],
        }
        if report.single_bmu is not None:
            sb = report.single_bmu
            out["single_bmu"] = {
                "file_size": sb.file_size,
                "firmware_version": sb.firmware_version,
                "file_count": sb.file_count,
                "size_check_ok": sb.size_check_ok,
                "file_count_check_ok": sb.file_count_check_ok,
                "miner_pem_well_formed": sb.miner_pem_well_formed,
                "miner_pem_verified": sb.miner_pem_verified,
                "root_key_id": sb.root_key_id,
                "master_signature_verified": sb.master_signature_verified,
                "miner_type_expected": sb.miner_type_expected,
                "miner_type_header_hash": f"0x{sb.miner_type_header_hash:016x}",
                "miner_type_expected_hash": (
                    f"0x{sb.miner_type_expected_hash:016x}"
                    if sb.miner_type_expected_hash is not None
                    else None
                ),
                "miner_type_match": sb.miner_type_match,
                "miner_type_sku_recognized": sb.miner_type_sku_recognized,
                "miner_type_chip": sb.miner_type_chip,
                "components": [
                    {
                        "index": c.index,
                        "name": c.name,
                        "type_id": c.type_id,
                        "size": c.size,
                        "signature_verified": c.signature_verified,
                        "detail": c.detail,
                    }
                    for c in sb.components
                ],
                "detail": sb.detail,
            }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        # Fail closed: a single-BMU verify that did not fully pass (incl.
        # a cross-model miner-type mismatch) exits non-zero for scripts.
        if report.scheme == "single_bmu" and report.overall_status().startswith("FAIL"):
            sys.exit(4)
        return

    console.print(f"[bold]Firmware verification:[/bold] {bmu_path}")
    console.print(f"  Scheme: [bold cyan]{report.scheme}[/bold cyan]")
    console.print(f"  Overall: [bold cyan]{report.overall_status()}[/bold cyan]")

    if report.scheme == "single_bmu" and report.single_bmu is not None:
        sb = report.single_bmu

        def _tri(v: object) -> str:
            if v is None:
                return "[yellow]N/A[/yellow]"
            return "[green]TRUE[/green]" if v else "[red]FALSE[/red]"

        console.print(f"  Firmware version: {sb.firmware_version or '-'}")
        console.print(f"  Components: {sb.file_count}")
        console.print(f"  Size check: {_tri(sb.size_check_ok)}")
        console.print(f"  File-count/bitmap check: {_tri(sb.file_count_check_ok)}")
        console.print(f"  miner.pem well-formed: {_tri(sb.miner_pem_well_formed)}")
        console.print(
            f"  miner.pem verified: {_tri(sb.miner_pem_verified)}"
            + (f" (root={sb.root_key_id})" if sb.root_key_id else "")
        )
        console.print(f"  Master signature verified: {_tri(sb.master_signature_verified)}")
        if sb.miner_type_expected is not None:
            console.print(
                f"  Miner-type gate: expected='{sb.miner_type_expected}' "
                f"hash=0x{sb.miner_type_header_hash:016x} match={_tri(sb.miner_type_match)}"
            )
            if sb.miner_type_sku_recognized is not None:
                console.print(
                    f"  SKU recognized: {_tri(sb.miner_type_sku_recognized)}"
                    + (f" chip={sb.miner_type_chip}" if sb.miner_type_chip else "")
                )
        table = Table(title="Single-BMU components")
        table.add_column("#")
        table.add_column("Name")
        table.add_column("Type", justify="right")
        table.add_column("Size", justify="right")
        table.add_column("Sig")
        table.add_column("Detail", overflow="fold")
        for c in sb.components:
            table.add_row(
                str(c.index),
                c.name,
                str(c.type_id),
                f"{c.size:>13,}",
                _tri(c.signature_verified),
                c.detail,
            )
        console.print(table)
        if report.overall_status().startswith("FAIL"):
            sys.exit(4)
        return

    if report.scheme == "rsa2048":
        console.print(f"  Layer 1 root pubkey loaded: {report.layer1_root_pubkey_loaded}")
        console.print(f"  Layer 1 miner.pem supplied: {report.layer1_miner_pem_supplied}")
        console.print(
            f"  Layer 1 miner.pem.sig supplied: {report.layer1_miner_pem_signature_supplied}"
        )
        if report.layer1_verified is None:
            console.print("  Layer 1 verified: [yellow]N/A[/yellow] (input files not provided)")
        elif report.layer1_verified:
            console.print(f"  Layer 1 verified: [green]TRUE[/green] ({report.layer1_detail})")
        else:
            console.print(f"  Layer 1 verified: [red]FALSE[/red] ({report.layer1_detail})")

        table = Table(title="Signed partitions")
        table.add_column("Variant")
        table.add_column("Embedded PEM")
        table.add_column("Bits", justify="right")
        table.add_column("Exp", justify="right")
        table.add_column("Payload sig")
        table.add_column("Detail", overflow="fold")
        for pv in report.payload_verifications:
            emb = "[green]ok[/green]" if pv.embedded_pubkey_well_formed else "[red]fail[/red]"
            sig: str
            if pv.payload_signature_verified is None:
                sig = "[yellow]N/A[/yellow]"
            elif pv.payload_signature_verified:
                sig = "[green]TRUE[/green]"
            else:
                sig = "[red]FALSE[/red]"
            table.add_row(
                pv.name,
                emb,
                str(pv.embedded_pubkey_bits) if pv.embedded_pubkey_bits else "-",
                str(pv.embedded_pubkey_exponent) if pv.embedded_pubkey_exponent else "-",
                sig,
                pv.detail,
            )
        console.print(table)
        return

    # ECDSA P-256 4× rendering
    table = Table(title="VNish 4xECDSA P-256 verifications")
    table.add_column("Payload")
    table.add_column("k", justify="right")
    table.add_column("Valid pairs", justify="right")
    table.add_column("Passed")
    table.add_column("Detail", overflow="fold")
    for ev in report.ecdsa_verifications:
        passed = "[green]TRUE[/green]" if ev.passed else "[red]FALSE[/red]"
        table.add_row(
            ev.payload_name,
            str(ev.threshold_k),
            f"{ev.valid_count}/{4 * ev.pubkey_count}",
            passed,
            ev.detail,
        )
    console.print(table)
    if not report.ecdsa_verifications:
        console.print(
            "[yellow]No payload supplied — scheme detected but signatures not verified. "
            "Pass --payload <FILE> to verify.[/yellow]"
        )


def run_decrypt_s21(args: argparse.Namespace) -> None:
    """``dcent decrypt-bmu-s21`` — parse S21 BMU AMLSECU! container.

    Extract-only. Requires ``--i-acknowledge-aml-extract-only`` flag.
    Cannot decrypt without operator-supplied RSA private key.
    """
    console = Console()
    bmu_path = Path(args.bmu_path).expanduser()
    output_format = getattr(args, "output_format", "table")

    if not getattr(args, "acknowledged_extract_only", False):
        msg_lines = [
            "ERROR: --i-acknowledge-aml-extract-only flag required.",
            "       This subcommand parses S21 BMU containers but cannot decrypt",
            "       without operator-supplied RSA private key. Decryption does NOT",
            "       enable an AMLCtrl install path -- control-board-swap remains",
            "       canonical (see docs/security/AMLCTRL_BOUNDARY.md).",
        ]
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "GATE_NOT_ACKNOWLEDGED",
                        "detail": "\n".join(msg_lines),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            for line in msg_lines:
                console.print(f"[red]{line}[/red]")
        sys.exit(2)

    if not bmu_path.is_file():
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "FAIL_NOT_FOUND",
                        "detail": f"file not found: {bmu_path}",
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]ERROR:[/red] file not found: {bmu_path}")
        sys.exit(2)

    blob = bmu_path.read_bytes()
    try:
        container = parse_amlsecu(blob)
    except AmlsecuParseError as exc:
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "FAIL_PARSE",
                        "detail": str(exc),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]AMLSECU! parse failed:[/red] {exc}")
        sys.exit(3)

    # Successful parse — extract sizes (no decryption).
    payload_bytes_len = len(extract_payload_section(blob, container))
    rsa_wrap_len = len(extract_rsa_wrap_section(blob, container))

    if output_format == "json":
        out = {
            "bmu_path": str(bmu_path),
            "device_contact": "none",
            "overall": "PARSED_EXTRACT_ONLY",
            "container": {
                "magic": container.magic.decode("ascii", errors="replace"),
                "version": container.version,
                "header_size": container.header_size,
                "rsa_wrap_offset": container.rsa_wrap_offset,
                "rsa_wrap_size": rsa_wrap_len,
                "rsa_key_bits": container.rsa_key_bits(),
                "payload_offset": container.payload_offset,
                "payload_size": payload_bytes_len,
                "aes_iv_hex": container.aes_iv.hex(),
                "flags": container.flags,
            },
            "decrypt_status": "NOT_ATTEMPTED_NO_OPERATOR_KEY",
            "amlctrl_install_status": (
                "NOT_ENABLED — control-board-swap to am3-bb is canonical "
                "install per docs/security/AMLCTRL_BOUNDARY.md"
            ),
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return

    console.print(f"[bold]AMLSECU! container parsed:[/bold] {bmu_path}")
    console.print(f"  Magic: {container.magic.decode('ascii', errors='replace')}")
    console.print(f"  Version: 0x{container.version:08X}")
    console.print(
        f"  RSA-OAEP wrap: offset=0x{container.rsa_wrap_offset:X}, "
        f"size=0x{container.rsa_wrap_size:X} ({container.rsa_wrap_size} bytes — "
        f"RSA-{container.rsa_key_bits()})"
    )
    console.print(
        f"  Payload (AES-CBC encrypted): offset=0x{container.payload_offset:X}, "
        f"size=0x{container.payload_size:X} ({container.payload_size} bytes)"
    )
    console.print(f"  AES IV: {container.aes_iv.hex()}")
    console.print(
        "[yellow]NOTE:[/yellow] Payload remains encrypted. Decryption requires "
        "operator-supplied\n"
        "      RSA private key (NOT in this repo). Bitmain holds the canonical "
        "key;\n"
        "      this tool only parses container structure."
    )
