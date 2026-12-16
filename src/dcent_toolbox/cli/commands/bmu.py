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
import csv
import io
import json
import sys
from pathlib import Path
from typing import Any, List

from rich.console import Console
from rich.table import Table

from dcent_toolbox.bmu import (
    DEFAULT_THRESHOLD_K,
    extract_bmu,
    is_single_bmu,
    parse_bmu,
    parse_single_bmu,
    verify_bmu,
)
from dcent_toolbox.bmu.identity import (
    describe_header_hash,
    identities_for_merge,
)
from dcent_toolbox.bmu.oracle import (
    FILEPARSER_MINER_TYPE_MISMATCH_RC,
    FileParserOracle,
    OracleUnavailableError,
    derive_fileparser_env,
    probe_qemu_arm,
)
from dcent_toolbox.bmu.decrypt_s21 import (
    AMLSECU_MAGIC,
    AmlsecuParseError,
    extract_payload_section,
    extract_rsa_wrap_section,
    parse_amlsecu,
)
from dcent_toolbox.bmu.amlsecu_boot import (
    AmlsecuBootParseError,
    extract_amlsecu_boot_regions,
    inspect_amlsecu_boot_layout,
    parse_digest_prefixed_enc,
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
        help="Extract Bitmain BMU partitions or components to a directory (read-only)",
        description=(
            "Parse a Bitmain BMU firmware container and write each "
            "merge partition to <output-dir>/<variant_name>.bin, or each "
            "single-BMU component under its fixed component name "
            "(datafile.bin for type 9). This "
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
        help="Verify Bitmain BMU signatures or identify the VNish .SIG format (ECDSA verification unavailable)",
        description=(
            "Verify a firmware signature chain locally. A Bitmain single BMU "
            "checks the signing certificate against the known roots, each "
            "component signature and the container master signature. A merge "
            "BMU checks its embedded RSA keys and accepts optional detached "
            "miner.pem inputs. This command recognizes the VNish .SIG format. "
            "ECDSA verification is unavailable because production P-256 keys are absent "
            "(BLOCKED_R3_PUBKEYS)."
        ),
    )
    vp.add_argument("bmu_path", help="Path to the .bmu container or .SIG file")
    vp.add_argument(
        "--scheme",
        choices=("rsa2048", "ecdsa_p256_4x", "auto"),
        default="auto",
        help=(
            "Signature format. Auto recognizes single and merge BMUs as "
            "rsa2048 and a 256-byte file of four P-256 pairs as ecdsa_p256_4x."
        ),
    )
    vp.add_argument(
        "--miner-pem",
        default=None,
        help=(
            "[merge BMU] Optional miner.pem for the detached root signature check."
        ),
    )
    vp.add_argument(
        "--miner-pem-sig",
        default=None,
        help="[merge BMU] Detached signature for --miner-pem.",
    )
    vp.add_argument(
        "--payload",
        default=None,
        help=(
            "[ecdsa_p256_4x only] Path to the signed payload. Verification "
            "requires P-256 keys, which are unavailable in the CLI."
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
            "[single BMU] Exact stock subtype, such as "
            "zynq7007_U2HB83XXX. Its CityHash64 must match the BMU header. "
            "BBCtrl_BHB42XXX also enables the stock BeagleBone recovery key."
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

    # === describe-amlsecu-boot ======================================
    # 2026-10-12 amlsecu-decode lane — verified AMLSECU! boot-header
    # metadata parser (records/digests/signature slot; no decryption).
    ap = subparsers.add_parser(
        "describe-amlsecu-boot",
        help=(
            "Surface AMLSECU! secure-boot header fields as metadata "
            "(verified format; no decryption)"
        ),
        description=(
            "Parse the AMLSECU! record table embedded at image offset "
            "0x400 of an aml-generation boot image (Bitmain datafile / "
            "VNish SD-kit PARTITION_boot): version, build timestamp, "
            "per-region src/dataLen/regionSize, the 32-byte key digest "
            "per record (fleet-global platform-key selector), and the "
            "0x200-byte RSA header-signature slot at 0x600. Metadata "
            "only — encrypted regions are never transformed. Also "
            "describes digest-prefixed standalone ENC kit files "
            "(--enc-prefix)."
        ),
    )
    ap.add_argument(
        "image_path",
        help=(
            "Path to the boot image (extracted .bmu datafile component "
            "or SD-kit PARTITION_boot), or to a digest-prefixed ENC "
            "file with --enc-prefix"
        ),
    )
    ap.add_argument(
        "--enc-prefix",
        action="store_true",
        help="Treat the input as a digest-prefixed standalone ENC file",
    )
    ap.add_argument(
        "--stock-s21-pro-plus",
        action="store_true",
        help="Preview exact official S21 Pro+ boot role metadata directly from the original BMU",
    )
    ap.add_argument(
        "--extract-regions",
        default=None,
        metavar="NEW_DIR",
        help=(
            "Write exact header/wrapped-region/trailer research spans and a "
            "source-hash manifest to a new directory; requires matching "
            "Android/AMLSECU ranges, no decryption or boot authentication"
        ),
    )
    ap.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    ap.set_defaults(func=run_describe_amlsecu_boot)

    zp = subparsers.add_parser(
        "describe-zynq-boot",
        help="Inspect plaintext Zynq BMU boot/storage components and the observed SD loader plan",
        description="Check Bootgen, kernel/ramdisk CRCs, device-tree RAM/NAND declarations and stock SD staging. Reads one ordinary BMU file; never runs target code or opens a device.",
    )
    zp.add_argument("bmu_path", help="Plaintext single-BMU containing BOOT.bin, DTB, kernel and update ramdisk")
    zp.add_argument("--verify-bootgen-signatures", action="store_true",
                    help="Check the Zynq-7000 BOOT.bin RSA signatures against its embedded keys")
    zp.add_argument("--output-format", choices=("table", "json", "csv"), default=argparse.SUPPRESS)
    zp.set_defaults(func=run_describe_zynq_boot)

    # === oracle-bmu =================================================
    # 2026-10-12 toolbox-oracle lane — productized E15 qemu-arm
    # FileParser acceptance oracle (security doc §6.2).
    op = subparsers.add_parser(
        "oracle-bmu",
        help=(
            "Verify BMU miner-type identity preimages with the device's "
            "own FileParser under qemu-arm (read-only, offline)"
        ),
        description=(
            "Execute a stock Bitmain FileParser ARM binary under qemu-arm "
            "user-mode emulation and use its accept (rc=0) vs "
            "miner-type-mismatch (rc=30) discrimination as an oracle for "
            "miner-type identity strings: a candidate identity is a "
            "CONFIRMED preimage of the image's header miner_type_hash "
            "(u64 LE @2) exactly when the device binary accepts it and "
            "prints CityHash64(identity) itself.\n"
            "The FileParser binary + sysroot + bitmain.pub are either "
            "supplied directly (--fileparser/--sysroot/--pubkey) or "
            "derived from a held single-BMU image into a scratch workdir "
            "(needs debugfs/cpio on PATH). The MINERFS parser enforces "
            "the gate; the update-env parser does not (it is flagged in "
            "the output when derived).\n"
            "Requires the host package qemu-user (qemu-arm). Never "
            "installs it, never touches the network or devices."
        ),
    )
    op.add_argument("bmu_path", help="Path to the .bmu image to test identities against")
    op.add_argument(
        "--identity",
        dest="identities",
        action="append",
        default=None,
        help=(
            "Candidate identity string (repeatable). Default: the "
            "device-derived subtype (when deriving the oracle env) plus "
            "the resolved-table identity for the header hash."
        ),
    )
    op.add_argument(
        "--fileparser",
        default=None,
        help="Pre-extracted stock FileParser ARM binary (else derived from the BMU)",
    )
    op.add_argument(
        "--sysroot",
        default=None,
        help="Device library tree for qemu -L (required with --fileparser)",
    )
    op.add_argument(
        "--pubkey",
        default=None,
        help="bitmain.pub path (required with --fileparser)",
    )
    op.add_argument(
        "--workdir",
        default=None,
        help=(
            "Scratch dir for the derived oracle environment "
            "(default: a fresh mkdtemp under /tmp)"
        ),
    )
    op.add_argument(
        "--qemu",
        default=None,
        help="qemu-arm binary override (default: qemu-arm on PATH)",
    )
    op.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Per-identity execution timeout in seconds (default: 120)",
    )
    op.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const="json",
        default="table",
        help="Output as JSON",
    )
    op.set_defaults(func=run_oracle)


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

    if is_single_bmu(bmu_path):
        _run_extract_single(args, bmu_path, out_dir, console)
        return

    container = parse_bmu(bmu_path)
    written = extract_bmu(bmu_path, out_dir)
    identity_rows = {row["index"]: row for row in identities_for_merge(container)}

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
                    "derived_identity": identity_rows.get(p.index, {}).get("identity"),
                    "identity_hash_match": identity_rows.get(p.index, {}).get("match"),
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
    table.add_column("Identity", overflow="fold")
    table.add_column("Law")
    table.add_column("Output", overflow="fold")
    for p, f in zip(container.partitions, written + [None] * len(container.partitions)):
        row = identity_rows.get(p.index)
        law = "-"
        if row is not None:
            law = "[green]MATCH[/green]" if row["match"] else "[yellow]copy/short-name[/yellow]"
        table.add_row(
            str(p.index),
            p.variant_name or "-",
            p.hw_version or "-",
            f"0x{p.bmu_offset:08X}",
            f"{p.part_size:>11,}",
            "Y" if p.is_signed else "n",
            (str(row["identity"]) if row is not None else "-"),
            law,
            (str(f) if f is not None else "-"),
        )
    console.print(table)
    console.print(f"[green]Wrote {len(written)} partitions to[/green] {out_dir}")


def _run_extract_single(
    args: argparse.Namespace, bmu_path: Path, out_dir: Path, console: Console
) -> None:
    container = parse_single_bmu(bmu_path)
    written = extract_bmu(bmu_path, out_dir)
    header = container.header
    identity = describe_header_hash(header.miner_type_hash)
    if getattr(args, "output_format", "table") == "json":
        out = {
            "bmu_path": str(bmu_path),
            "output_dir": str(out_dir),
            "device_contact": "none",
            "container_format": "single_bmu",
            "header": {
                "magic": f"0x{header.magic:02X}",
                "miner_type_hash": f"0x{header.miner_type_hash:016X}",
                "firmware_version": header.firmware_version,
                "content_bitmap": f"0x{header.content_bitmap:04X}",
                "file_count": header.file_count,
                "file_size": container.file_size,
                "size_matches": container.size_matches(),
                "file_count_matches": container.file_count_matches(),
            },
            "identity": identity,
            "components": [
                {
                    "index": component.index,
                    "type_id": component.type_id,
                    "name": component.name,
                    "size": component.size,
                    "data_offset": component.data_offset,
                    "sig_offset": component.sig_offset,
                    "extracted_file": str(destination),
                }
                for component, destination in zip(header.files, written)
            ],
            "extracted_files": [str(path) for path in written],
            "payload_transform": "none; encrypted bytes remain encrypted",
            "signature_verification": "not attempted; use verify-bmu on the original image",
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        return

    table = Table(title=f"Single-BMU components in {bmu_path.name}")
    for label in ("#", "Component", "Offset", "Size", "Output"):
        table.add_column(label)
    for component, destination in zip(header.files, written):
        table.add_row(
            str(component.index), component.name, f"0x{component.data_offset:X}",
            str(component.size), str(destination),
        )
    console.print(table)
    console.print(
        f"Miner-type hash: 0x{header.miner_type_hash:016X}; "
        f"identity: {identity['status']}"
    )
    console.print(f"Wrote {len(written)} components to {out_dir}; payload bytes unchanged.")
    console.print("Encrypted bytes remain encrypted; use verify-bmu to check signatures.")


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
                "miner_type_identity": describe_header_hash(sb.miner_type_header_hash),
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
        identity_desc = describe_header_hash(sb.miner_type_header_hash)
        if identity_desc["status"] == "resolved":
            console.print(
                f"  Derived identity: [green]{identity_desc['identity']}[/green] "
                f"({identity_desc['model']})"
            )
        elif identity_desc["status"] == "unresolved":
            console.print(f"  Derived identity: [yellow]UNRESOLVED[/yellow] ({identity_desc['detail']})")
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


def _run_s21_pro_plus_stock_preview(args, image_path, output_format, console) -> int:
    from dcent_toolbox.core.s21_pro_plus_stock_preview import inspect_s21_pro_plus_stock

    try:
        if getattr(args, "enc_prefix", False) or getattr(args, "extract_regions", None) is not None:
            raise ValueError("S21 Pro+ stock preview accepts only an original BMU and creates no output")
        report = inspect_s21_pro_plus_stock(image_path)
        code = 0
    except (OSError, ValueError) as error:
        report = {"state": "s21_pro_plus_stock_preview_refused", "reason": str(error), "output_created": False,
                  "boot_role_exported": False, "install_authorized": False,
                  "device_contact": "none", "network_contact": "none"}
        code = 2

    if output_format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    elif code:
        console.print(report["reason"], markup=False)
    else:
        issuer = report["stock_issuer_root_id"] or "unverified"
        console.print(f"S21 Pro+ stock preview  {report['stock_release']}")
        console.print(f"Controller subtype  {report['stock_subtype']}")
        console.print(f"Catalog hashboard  {report['catalog_hashboard']}")
        console.print(f"Stock issuer  {issuer}")
        for role in report["datafile"]["sealed_roles"]:
            console.print(f"Protected {role['name']}  {role['declared_bytes']:,} bytes")
    return code


def run_describe_amlsecu_boot(args: argparse.Namespace) -> int | None:
    """``dcent describe-amlsecu-boot`` — verified AMLSECU header metadata."""
    console = Console()
    image_path = Path(args.image_path).expanduser()
    output_format = getattr(args, "output_format", "table")
    if getattr(args, "stock_s21_pro_plus", False):
        return _run_s21_pro_plus_stock_preview(args, image_path, output_format, console)

    if not image_path.is_file():
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "image_path": str(image_path),
                        "device_contact": "none",
                        "overall": "FAIL_NOT_FOUND",
                        "detail": f"file not found: {image_path}",
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]ERROR:[/red] file not found: {image_path}")
        sys.exit(2)

    blob = image_path.read_bytes()
    try:
        if getattr(args, "enc_prefix", False):
            if getattr(args, "extract_regions", None):
                raise AmlsecuBootParseError("--extract-regions cannot be combined with --enc-prefix")
            desc = parse_digest_prefixed_enc(blob)
        else:
            desc = inspect_amlsecu_boot_layout(blob)
            if getattr(args, "extract_regions", None):
                destination = Path(args.extract_regions).expanduser()
                manifest = extract_amlsecu_boot_regions(blob, destination)
                desc["research_split"] = {"directory": str(destination), "manifest": manifest}
    except AmlsecuBootParseError as exc:
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "image_path": str(image_path),
                        "device_contact": "none",
                        "overall": "FAIL_PARSE",
                        "detail": str(exc),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]AMLSECU boot parse failed:[/red] {exc}")
        sys.exit(3)

    if output_format == "json":
        sys.stdout.write(
            json.dumps(
                {
                    "image_path": str(image_path),
                    "device_contact": "none",
                    "overall": "DESCRIBED_METADATA_ONLY",
                    "describe": desc,
                },
                indent=2,
            )
            + "\n"
        )
        return

    console.print(f"[bold]AMLSECU boot image described:[/bold] {image_path}")
    if "research_split" in desc:
        console.print(f"  Research spans written: {desc['research_split']['directory']}")
    if "record_count" in desc:
        console.print(f"  Boot magic: {desc['boot_magic']}")
        console.print(f"  AMLSECU version: {desc['amlsecu_version']}")
        console.print(f"  Build timestamp: {desc['build_timestamp']}")
        console.print(f"  Records: {desc['record_count']} (chain={desc['records_chain']})")
        console.print(f"  Android/record span join: {desc['android_mapping']['complete']}")
        for issue in desc["android_mapping"]["issues"]:
            console.print(f"    {issue}")
        for r in desc["records"]:
            console.print(
                f"   rec{r['index']}: src={r['src_offset']} dataLen={r['data_length']} "
                f"region={r['region_size']} granularity={r['granularity']}"
            )
            console.print(
                f"         key_digest={r['key_digest']} "
                f"(fleet={r['uses_fleet_digest']})"
            )
        console.print(
            f"  Header signature: {desc['header_signature_offset']}+"
            f"{desc['header_signature_size']}B sha256={desc['header_signature_sha256']}"
        )
        console.print(
            f"  Fleet key digest: {desc['fleet_key_digest']} "
            f"(all records: {desc['all_records_fleet_digest']})"
        )
    else:
        console.print(f"  Key digest prefix: {desc['key_digest']}")
        console.print(f"  Matches fleet digest: {desc['matches_fleet_digest']}")
        console.print(
            f"  Ciphertext: offset={desc['ciphertext_offset']} "
            f"length={desc['ciphertext_length']}"
        )
    console.print(
        "[yellow]NOTE:[/yellow] Metadata only — encrypted regions are never "
        "decrypted by this tool."
    )


def run_describe_zynq_boot(args: argparse.Namespace) -> int:
    """Describe immutable boot artifacts; no target executable is launched."""
    from dcent_toolbox.bmu.zynq_boot_inspect import MAX_IMAGE_BYTES, inspect_zynq_bmu_boot
    from dcent_toolbox.core.zynq_boot_signatures import ZynqBootSignatureError
    from dcent_toolbox.core.zynq_native_sd_card import _snapshot

    image = Path(args.bmu_path).expanduser()
    try:
        inspected = inspect_zynq_bmu_boot(
            _snapshot(image, MAX_IMAGE_BYTES),
            check_bootgen_signatures=getattr(args, "verify_bootgen_signatures", False),
        )
        payload = {"image_path": str(image), "device_contact": "none",
                   "overall": "DESCRIBED_BOOT_COMPONENTS", "describe": inspected}
        status = 0
    except ZynqBootSignatureError as error:
        payload = {"image_path": str(image), "device_contact": "none",
                   "overall": "FAIL_BOOTGEN_SIGNATURE", "detail": str(error)}
        status = 3
    except (OSError, ValueError) as error:
        payload = {"image_path": str(image), "device_contact": "none", "overall": "FAIL_PARSE", "detail": str(error)}
        status = 3
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        print(json.dumps(payload, indent=2))
    elif fmt == "csv":
        flat = {key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
                for key, value in payload.items()}
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        console.print(payload["overall"], markup=False)
        if status:
            console.print(payload["detail"], markup=False)
        else:
            console.print("  kernel: " + inspected["kernel"]["name"], markup=False)
            console.print("  declared RAM: " + str(sum(row["bytes"] for row in inspected["device_tree"]["memory_declarations"])) + " bytes", markup=False)
            for controller in inspected["device_tree"]["nand_controllers"]:
                for partition in controller["partitions"]:
                    console.print(f"  NAND {partition['label']}: {partition['offset']:#x} + {partition['bytes']:#x}", markup=False)
            console.print("  SD loader contract observed: " + str(inspected["loader_plan"]["supported_standard_contract"]), markup=False)
            if signature_check := inspected.get("bootgen_signature_check"):
                console.print(f"  Bootgen sections verified with embedded keys: {len(signature_check['certificates'])}")
            console.print("  Device trust, boot mode and physical operation require hardware qualification.")
    return status


def run_oracle(args: argparse.Namespace) -> None:
    """``dcent oracle-bmu`` — device-binary preimage oracle via qemu-arm."""
    console = Console()
    bmu_path = Path(args.bmu_path).expanduser()
    output_format = getattr(args, "output_format", "table")

    probe = probe_qemu_arm(args.qemu or "qemu-arm")
    if not probe.available:
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "ORACLE_UNAVAILABLE",
                        "detail": probe.detail,
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]ORACLE UNAVAILABLE:[/red] {probe.detail}")
        sys.exit(3)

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

    identities: List[str] = list(getattr(args, "identities", None) or [])
    environment = None
    derived_subtype = None
    derived_note = ""
    try:
        if args.fileparser:
            if not (args.sysroot and args.pubkey):
                console.print(
                    "[red]ERROR:[/red] --fileparser requires --sysroot and --pubkey"
                )
                sys.exit(2)
            fileparser = Path(args.fileparser).expanduser()
            sysroot = Path(args.sysroot).expanduser()
            pubkey = Path(args.pubkey).expanduser()
            workdir = None
        else:
            import tempfile

            workdir = (
                Path(args.workdir).expanduser()
                if args.workdir
                else Path(tempfile.mkdtemp(prefix="dcent-oracle-"))
            )
            env = derive_fileparser_env(bmu_path, workdir)
            fileparser = env.fileparser
            sysroot = env.sysroot
            pubkey = env.bitmain_pub
            environment = env.environment
            derived_subtype = env.subtype
            if not identities and env.subtype:
                identities.append(env.subtype)
            derived_note = (
                f"derived {env.environment} parser + sysroot into {workdir}"
            )
    except OracleUnavailableError as exc:
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "ORACLE_ENV_UNAVAILABLE",
                        "detail": str(exc),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]ORACLE ENV UNAVAILABLE:[/red] {exc}")
        sys.exit(3)
    except (ValueError, FileNotFoundError) as exc:
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "FAIL_DERIVE",
                        "detail": str(exc),
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(f"[red]ERROR:[/red] {exc}")
        sys.exit(2)

    # Supplement the resolved-table identity for this image's header hash.
    from dcent_toolbox.bmu.parser import is_single_bmu, parse_single_bmu
    from dcent_toolbox.bmu.identity import identity_for_single_bmu

    table_identity = None
    if is_single_bmu(bmu_path):
        row = identity_for_single_bmu(parse_single_bmu(bmu_path))
        if row is not None and row.identity not in identities:
            table_identity = row.identity
            identities.append(row.identity)

    if not identities:
        if output_format == "json":
            sys.stdout.write(
                json.dumps(
                    {
                        "bmu_path": str(bmu_path),
                        "device_contact": "none",
                        "overall": "NO_CANDIDATES",
                        "detail": "no --identity given and none derivable",
                    },
                    indent=2,
                )
                + "\n"
            )
        else:
            console.print(
                "[red]ERROR:[/red] no candidate identities (pass --identity)"
            )
        sys.exit(2)

    oracle = FileParserOracle(qemu=args.qemu or "qemu-arm", timeout_s=args.timeout)
    results = [
        oracle.run(fileparser, bmu_path, identity, pubkey, sysroot=sysroot)
        for identity in identities
    ]

    any_accepted = any(r.accepted for r in results)
    all_decisive = all(
        r.returncode in (0, FILEPARSER_MINER_TYPE_MISMATCH_RC) for r in results
    )

    if output_format == "json":
        out = {
            "bmu_path": str(bmu_path),
            "device_contact": "none",
            "qemu": probe.qemu_path,
            "fileparser": str(fileparser),
            "sysroot": str(sysroot),
            "environment": environment,
            "derived_subtype": derived_subtype,
            "derived_note": derived_note or None,
            "overall": "ACCEPTED" if any_accepted else "REJECTED",
            "results": [
                {
                    "identity": r.identity,
                    "returncode": r.returncode,
                    "verdict": r.verdict,
                    "parser_reported_hash": (
                        f"0x{r.parser_reported_hash:016x}"
                        if r.parser_reported_hash is not None
                        else None
                    ),
                    "bmu_hash": (
                        f"0x{r.bmu_hash:016x}" if r.bmu_hash is not None else None
                    ),
                    "preimage_confirmed": r.preimage_confirmed,
                    "error": r.error,
                }
                for r in results
            ],
        }
        sys.stdout.write(json.dumps(out, indent=2) + "\n")
        if not (any_accepted and all_decisive):
            sys.exit(4)
        return

    console.print(f"[bold]FileParser identity oracle:[/bold] {bmu_path}")
    if derived_note:
        console.print(f"  Environment: [cyan]{derived_note}[/cyan]")
        if environment == "update":
            console.print(
                "  [yellow]NOTE:[/yellow] the update-env parser does NOT enforce "
                "the miner-type gate (any -f accepts); use the minerfs parser "
                "for identity discrimination."
            )
    table = Table(title="Identity oracle results")
    table.add_column("Identity", overflow="fold")
    table.add_column("rc", justify="right")
    table.add_column("Verdict")
    table.add_column("h(identity) by device")
    for r in results:
        verdict_color = (
            "green" if r.accepted else ("red" if r.returncode == 30 else "yellow")
        )
        table.add_row(
            r.identity,
            str(r.returncode),
            f"[{verdict_color}]{r.verdict}[/{verdict_color}]",
            f"0x{r.parser_reported_hash:016x}"
            if r.parser_reported_hash is not None
            else "-",
        )
    console.print(table)
    for r in results:
        if r.accepted:
            console.print(
                f"[green]CONFIRMED preimage:[/green] {r.identity!r} "
                + (
                    f"(device-printed hash matches house CityHash64: {r.preimage_confirmed})"
                    if r.parser_reported_hash is not None
                    else ""
                )
            )
    if not (any_accepted and all_decisive):
        sys.exit(4)
