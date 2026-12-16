# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent recovery media <board-target>` / `dcent recovery verify <img>`.

The known-good SD *recovery media* producer — the safe sibling of the
full-NAND restore executor. It only ever emits a regular ``.img`` file on
the host plus a hash-manifest; it NEVER opens a physical block device and
never contacts a miner. It requires a pinned, model-specific recovery
image and an ordinary output path. Exact S21 Amlogic requests point to
local verification of signed DCENT_OS management media.

Subcommands:
- ``media <board-target> [--output IMG]`` — emit the verbatim held recovery
  image + ``<img>.manifest.json``. With no ``--output`` it plans (verifies
  the held donor against its pin, emits nothing).
- ``verify <img> [--manifest M]`` — re-check an emitted image against its
  manifest AND the canonical pin, entirely offline.
- ``amlogic-stock-card-readback`` — verify a transferred stock-only burn card.
- ``cvitek-emmc`` — prepare and verify stock eMMC partition inputs locally.
- ``nopic-loader-readback`` — verify a local A126 or Plus120 FAT review image.
- ``list`` — show producible targets + the honest maturity table.
- ``bb-runtime`` — contact a prepared BBCtrl RAM recovery card through its
  pinned, fixed SSH entry; native writes require a separate exact transaction.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.recovery_media import (
    EXTRA_ZYNQ_MEDIA_SPECS,
    RECOVERY_MEDIA_SPECS,
    RecoveryMediaOutcome,
    produce_recovery_media,
    verify_recovery_media,
)
from dcent_toolbox.core.am2_xilinx_recovery import (
    AM2_XILINX_RECOVERY_PROFILES,
    Am2XilinxRecoveryError,
    analyze_am2_xilinx_recovery,
    prepare_am2_xilinx_recovery_artifact,
)
from dcent_toolbox.core.am2_xilinx_held_media_census import (
    XilinxHeldMediaError,
    analyze_xilinx_held_media,
    held_xilinx_media_profiles,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "recovery",
        help="Produce/verify recovery media or use a prepared BBCtrl RAM recovery card",
        description=(
            "Known-good SD recovery-media producer — the safe sibling of the "
            "full-NAND restore executor. Emits a regular .img file + sha256 "
            "manifest from pinned, model-specific bytes without opening a block device "
            "or contacting a miner. Exact S21 Amlogic targets show how to verify signed "
            "DCENT_OS management media locally. The separate bb-runtime "
            "command contacts an explicitly addressed prepared BBCtrl recovery card."
        ),
    )
    sub = p.add_subparsers(dest="recovery_action", help="Recovery-media action")

    from dcent_toolbox.cli import stock_revert
    stock_p = sub.add_parser("stock", help="Prepare, execute or resume exact saved-stock SSH restore")
    stock_revert.add_arguments(stock_p)
    stock_p.set_defaults(func=stock_revert.invoke)

    aml_p = sub.add_parser("amlogic-vendor", help="Prepare or verify exact Amlogic recovery input files")
    aml_p.add_argument("--source", type=Path, required=True, help="Exact complete stock recovery ZIP")
    aml_p.add_argument("--vendor-source", type=Path, help="Exact supported AML v1.2.6 source ZIP to resolve (archive identity only)")
    aml_p.add_argument("--output", type=Path, help="Ordinary host directory; no card or device is selected")
    aml_mode = aml_p.add_mutually_exclusive_group()
    aml_mode.add_argument("--execute", action="store_true", help="Create a fresh host input directory")
    aml_mode.add_argument("--readback", action="store_true", help="Independently verify existing two-source output; write nothing")
    aml_p.set_defaults(func=run_amlogic_vendor)

    from dcent_toolbox.core.cv1835_emmc_recovery_inputs import SUPPORTED_TARGETS as cvitek_targets

    cvitek = sub.add_parser("cvitek-emmc", help="Verify or prepare stock Cvitek eMMC partition inputs")
    actions = cvitek.add_subparsers(dest="cvitek_action", required=True)
    for action in ("inspect", "prepare", "resume", "verify"):
        step = actions.add_parser(action, allow_abbrev=False)
        step.add_argument("--board-target", choices=cvitek_targets, required=True)
        step.add_argument("--source", type=Path, required=True, help="Original stock sd2nand archive")
        if action != "inspect":
            step.add_argument("--output", type=Path, required=True, help="Ordinary local input directory")
        step.set_defaults(func=run_cvitek_emmc)

    aml_card_p = sub.add_parser(
        "amlogic-stock-card-readback",
        help="Read back an ordinary stock-only image produced by sdcard aml-burn",
    )
    aml_card_p.add_argument("image", type=Path, help="Transferred or archived stock burn .img file")
    aml_card_p.add_argument("--board-target", required=True, help="Exact board target used by sdcard aml-burn")
    aml_card_p.add_argument("--stock-archive", type=Path, required=True, help="Original exact stock recovery ZIP")
    aml_card_p.add_argument(
        "--expected-image-sha256", required=True,
        help="image_sha256 from the original composer receipt kept independently of the transferred image",
    )
    aml_card_p.set_defaults(func=run_amlogic_stock_card_readback)

    nopic_p = sub.add_parser("nopic-loader-readback", help="Verify a local A126/Plus120 FAT loader review image")
    nopic_p.add_argument("image", type=Path, help="Read-only regular 96 MiB FAT32 volume or bounded MBR image")
    nopic_p.add_argument("--target", choices=("am3-s19jproa", "am3-s19jproplus"), required=True)
    nopic_p.add_argument("--expected-package-sha256", required=True,
                         help="Seven-file package SHA-256 saved by package nopic-loader inspect")
    nopic_p.set_defaults(func=run_nopic_loader_readback)

    t21_p = sub.add_parser(
        "t21-amlogic-inspect", help="Inspect the exact original Bitmain T21 Amlogic recovery ZIP",
        description="Report the pinned OEM ZIP's recovery item metadata without creating files or contacting a miner.",
    )
    t21_p.add_argument("--source", type=Path, required=True, help="Original Bitmain t21-flash-card-aml.zip")
    t21_p.set_defaults(func=run_t21_amlogic_inspect)

    media_p = sub.add_parser("media", help="Emit verbatim known-good SD recovery image + manifest")
    media_p.add_argument(
        "board_target",
        help=("Exact recovery profile, e.g. am1-s9, am2-s19j or am2-s19pro. "
              "Classic Zynq am1-s9i/am1-s9j select the am1-s9 vendor image; "
              "S9 SE/S9k C43 profiles are separate. Exact am3-s21 and amlogic-s21 "
              "show the local signed management-media verification route."),
    )
    media_p.add_argument(
        "--output",
        "-o",
        default=None,
        help="Output .img path. Omit to PLAN (verify held donor, emit nothing).",
    )
    media_p.set_defaults(func=run_media)

    verify_p = sub.add_parser(
        "verify", help="Re-check an emitted recovery image against its manifest + pin"
    )
    verify_p.add_argument("image_path", help="Path to the emitted recovery .img")
    verify_p.add_argument(
        "--manifest",
        default=None,
        help="Manifest path (default: <img>.manifest.json alongside the image).",
    )
    verify_p.set_defaults(func=run_verify)

    xilinx_p = sub.add_parser(
        "xilinx",
        help="Verify/materialize exact modern Xilinx vendor recovery media",
        description=(
            "Verify one target-bound held AM2 Xilinx recovery source. Output is "
            "a regular host file only, created exclusively after explicit vendor "
            "NAND-installer acknowledgement; block devices are never opened."
        ),
    )
    xilinx_p.add_argument(
        "target",
        help="Exact profile such as am2-xil-s19j, am2-xil-t21, or am2-xil-s21-hydro",
    )
    xilinx_p.add_argument(
        "--source",
        help="Optional exact source ZIP/image; defaults to the pinned held corpus",
    )
    xilinx_p.add_argument(
        "--output",
        help="New regular .img path; omit for analysis only",
    )
    xilinx_p.add_argument(
        "--execute",
        action="store_true",
        help="Materialize verified bytes to --output; block devices remain forbidden",
    )
    xilinx_p.add_argument(
        "--acknowledge-vendor-nand-installer",
        action="store_true",
        help="Acknowledge that booting the emitted vendor image may mutate miner NAND",
    )
    xilinx_p.set_defaults(func=run_xilinx)

    xilinx_held_p = sub.add_parser(
        "xilinx-held",
        help="Verify exact held Xilinx vendor archives without extracting or writing",
        description=(
            "Verify one target-bound held Xilinx vendor archive by exact path, size, "
            "SHA256, and bounded outer metadata. This analyzer never extracts members, "
            "creates media, contacts a miner, or authorizes DCENT_OS installation."
        ),
    )
    xilinx_held_p.add_argument(
        "target",
        help="Exact held-media target such as am2-s17plus or am2-xil-s21xp-hydro",
    )
    xilinx_held_p.add_argument(
        "--corpus-root",
        help="Workspace root containing research/ (defaults to this checkout)",
    )
    xilinx_held_p.set_defaults(func=run_xilinx_held)

    list_p = sub.add_parser("list", help="List producible targets + maturity table")
    list_p.set_defaults(func=run_list)

    from dcent_toolbox.cli import bb_recovery
    bb_p = sub.add_parser(
        "bb-runtime", help="Use pinned BBCtrl RAM recovery identity/transaction capabilities",
        description=bb_recovery.__doc__,
        epilog="Support DCENT development: https://d-central.tech/fund/",
    )
    bb_recovery.add_arguments(bb_p)
    bb_p.set_defaults(func=bb_recovery.invoke)

    catalog_p = sub.add_parser(
        "catalog",
        help="Print the per-rail recovery-media catalog (the E4 parity view)",
    )
    catalog_p.add_argument(
        "--json", action="store_true",
        help="Emit the catalog document JSON instead of the table",
    )
    catalog_p.set_defaults(func=run_catalog)

    p.set_defaults(func=lambda args: p.print_help())


def run_catalog(args):
    """The per-rail recovery-media catalog — every rail's recovery story."""
    from dcent_toolbox.core.recovery_media_publication import recovery_media_index

    document = recovery_media_index()
    if getattr(args, "json", False):
        print(json.dumps(document, indent=2))
        return 0
    console = Console()
    table = Table(
        title="Per-rail recovery media (the E4 parity catalog)",
        show_lines=False,
    )
    for column in ("family", "rail(s)", "media", "posture", "procedure / artifact"):
        table.add_column(column)
    for entry in document["rails"]:
        targets = entry["board_targets"]
        shown = ", ".join(targets[:3]) + (f" +{len(targets) - 3}" if len(targets) > 3 else "")
        action = entry.get("procedure") or entry.get("artifact_filename") or entry.get("reason", "")
        table.add_row(
            entry["family"], shown, entry["media_kind"], entry["posture"], action,
        )
    console.print(table)
    summary = document["summary"]
    console.print(
        f"{summary['entries']} lanes; {summary['staged_rails']} staged rails; "
        + ", ".join(
            f"{posture}={count}"
            for posture, count in summary["by_posture"].items()
            if count
        )
    )
    return 0


def _fmt(args: argparse.Namespace) -> str:
    return getattr(args, "output_format", "table")


def run_amlogic_vendor(args):
    try:
        vendor_source = getattr(args, "vendor_source", None)
        if getattr(args, "readback", False):
            if args.execute:
                raise ValueError("--execute and --readback are mutually exclusive")
            if vendor_source is None or args.output is None:
                raise ValueError("--readback requires --vendor-source and --output")
            from dcent_toolbox.core.amlogic_resolved_sd_readback import read_prepared_inputs
            result = read_prepared_inputs(args.output, vendor_source, args.source)
        else:
            if args.execute and args.output is None:
                raise ValueError("--execute requires --output")
            from dcent_toolbox.core.am3aml_install import prepare_vendor_sd_recovery
            result = prepare_vendor_sd_recovery(args.source, args.output, confirmed=args.execute,
                                                vendor_source=vendor_source)
    except (ValueError, OSError) as error:
        print(json.dumps({"state": "refused", "error": str(error)}))
        return 2
    print(json.dumps(result, indent=2))
    return 0


def run_cvitek_emmc(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.cv1835_emmc_recovery_inputs import BOUNDARIES, process_stock_emmc_inputs

    try:
        report = process_stock_emmc_inputs(args.board_target, args.source, args.cvitek_action,
                                           getattr(args, "output", None))
    except (OSError, ValueError) as error:
        report = {**BOUNDARIES, "state": "stock_emmc_inputs_refused", "error": str(error)}
        code = 2
    else:
        code = 0
    if _fmt(args) == "json":
        print(json.dumps(report, indent=2))
    elif code:
        Console(stderr=True).print(report["error"], markup=False)
    else:
        receipt = report["receipt"]
        Console().print(f"Verified {receipt['model']} Cvitek stock inputs ({args.cvitek_action})")
        if report["directory"]:
            Console().print(report["directory"], markup=False)
    return code


def run_amlogic_stock_card_readback(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.amlogic_stock_card_readback import BOUNDARIES, verify_stock_card

    try:
        report = verify_stock_card(
            args.image, board_target=args.board_target, stock_archive=args.stock_archive,
            expected_image_sha256=args.expected_image_sha256,
        )
    except (OSError, ValueError) as error:
        report = {**BOUNDARIES, "state": "stock_burn_card_readback_refused", "error": str(error)}
        code = 2
    else:
        code = 0
    if _fmt(args) == "json":
        print(json.dumps(report, indent=2))
    elif code:
        Console(stderr=True).print(report["error"], markup=False)
    else:
        Console().print(f"Verified {report['board_target']} stock recovery image SHA-256 {report['image_sha256']}")
    return code


def run_nopic_loader_readback(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.nopic_aml_loader import BOUNDARIES, inspect_media

    try:
        report = inspect_media(args.image, expected_target=args.target,
                               expected_package_sha256=args.expected_package_sha256)
    except (OSError, ValueError, TypeError, KeyError) as error:
        report = {**BOUNDARIES, "status": "local_nopic_loader_media_readback_refused", "reason": str(error)}
        code = 2
    else:
        code = 0
    if _fmt(args) == "json":
        print(json.dumps(report, indent=2))
    elif code:
        Console(stderr=True).print(report["reason"], markup=False)
    else:
        Console().print(f"Verified {report['board_target']} FAT review package SHA-256 {report['package']['sha256']}")
    return code


def run_t21_amlogic_inspect(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.t21_amlogic_oem_recovery import inspect_t21_amlogic_oem_recovery

    try:
        report = inspect_t21_amlogic_oem_recovery(args.source)
    except (OSError, ValueError) as error:
        print(json.dumps({"state": "refused", "error": str(error), "output_created": False}))
        return 2
    print(json.dumps(report, indent=2))
    return 0


def _discover_corpus_root(explicit: str | None) -> Path:
    if explicit:
        return Path(explicit)
    starts = (Path.cwd(), Path(__file__).resolve())
    seen: set[Path] = set()
    for start in starts:
        for candidate in (start, *start.parents):
            if candidate in seen:
                continue
            seen.add(candidate)
            if (candidate / "knowledge-base").is_dir():
                return candidate
    raise XilinxHeldMediaError(
        "cannot discover the DCENT Projects corpus root; pass --corpus-root explicitly"
    )


def run_media(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)
    output = Path(args.output) if args.output else None
    result = produce_recovery_media(args.board_target, output)
    row = result.to_dict()
    # The underlying legacy spec records a documented/manual console route,
    # not a retained target UART transcript.  This CLI must not promote that
    # documentation state to rank-38 followability.
    row["rank38_followable"] = False
    row["console_proof_state"] = "absent-no-retained-target-console-transcript"

    if fmt == "json":
        print(json.dumps({"result": row}, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(row.keys()))
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
    else:
        color = (
            "green"
            if result.outcome == RecoveryMediaOutcome.PRODUCED.value
            else ("yellow" if result.supported else "red")
        )
        console.print(f"[{color}]{result.outcome}[/{color}] — {result.message}")
        if result.output_image_path:
            console.print(f"  image:    {result.output_image_path}")
            console.print(f"  sha256:   {result.output_image_sha256}")
            console.print(f"  manifest: {result.manifest_path}")
        if result.recovery_maturity_claim:
            console.print(
                f"  recovery_maturity claim: {result.recovery_maturity_claim} "
                "(rank38_followable=False)"
            )
        console.print(f"  [dim]{result.detail}[/dim]")


def run_verify(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)
    manifest = Path(args.manifest) if args.manifest else None
    result = verify_recovery_media(Path(args.image_path), manifest)
    row = result.to_dict()
    row["rank38_followable"] = False
    row["console_proof_state"] = "absent-no-retained-target-console-transcript"

    if fmt == "json":
        print(json.dumps({"result": row}, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(row.keys()))
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
    else:
        color = "green" if result.verified else "red"
        console.print(f"[{color}]{result.outcome}[/{color}] — {result.message}")
        if result.image_sha256_actual:
            console.print(f"  sha256 actual:   {result.image_sha256_actual}")
            console.print(f"  sha256 expected: {result.image_sha256_expected}")
            if result.pin_sha256:
                console.print(f"  sha256 pin:      {result.pin_sha256}")


def run_xilinx(args: argparse.Namespace) -> int:
    """Analyze or materialize one exact target-bound Xilinx recovery image."""

    fmt = _fmt(args)
    try:
        source = Path(args.source) if args.source else None
        analysis = analyze_am2_xilinx_recovery(args.target, source)
        if args.execute and not args.output:
            raise Am2XilinxRecoveryError("--execute requires --output <new-regular.img>")
        if args.output:
            if not analysis.source_path:
                raise Am2XilinxRecoveryError(
                    "the exact source is unavailable; materialization cannot proceed"
                )
            result = prepare_am2_xilinx_recovery_artifact(
                args.target,
                Path(analysis.source_path),
                Path(args.output),
                execute=bool(args.execute),
                acknowledge_vendor_nand_installer=bool(args.acknowledge_vendor_nand_installer),
            )
            payload = result.to_dict()
            success = result.success
        else:
            payload = analysis.to_dict()
            success = analysis.state != "exact-source-missing"
    except (Am2XilinxRecoveryError, OSError, ValueError) as exc:
        payload = {
            "state": "refused",
            "success": False,
            "device_contact": "none",
            "network_contact": "none",
            "block_device_write": "none",
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "vendor_nand_execution_authorized": False,
            "persistent_storage_write_authorized": False,
            "dcent_payload_substitution_authorized": False,
            "console_proof_state": "absent-no-retained-target-console-transcript",
            "rank38_followable": False,
            "execution_state": "not_started",
            "message": str(exc),
        }
        success = False

    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = dict(payload)
        for key, value in tuple(flat.items()):
            if isinstance(value, (list, tuple, dict)):
                flat[key] = json.dumps(value, sort_keys=True)
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        color = "yellow" if success else "red"
        console.print(f"[{color}]{payload.get('state', 'refused')}[/{color}]")
        nested = payload.get("analysis")
        analysis_row = nested if isinstance(nested, dict) else payload
        console.print(f"  target: {analysis_row.get('target', args.target)}")
        console.print("  device contact: none")
        console.print("  block-device write: none")
        console.print("  rank-38 console followable: false")
        console.print("  DCENT payload substitution authorized: false")
        if payload.get("output_path"):
            console.print(f"  output: {payload.get('output_path')}")
            console.print(f"  manifest: {payload.get('manifest_path')}")
        for blocker in analysis_row.get("blockers", []):
            console.print(f"  [yellow]proof boundary:[/yellow] {blocker}")
        if payload.get("message"):
            console.print(f"  {payload.get('message')}")
    return 0 if success else 2


def run_xilinx_held(args: argparse.Namespace) -> int:
    """Verify one exact held archive while keeping every action authority false."""

    fmt = _fmt(args)
    try:
        corpus_root = _discover_corpus_root(getattr(args, "corpus_root", None))
        result = analyze_xilinx_held_media(args.target, corpus_root)
        payload = result.to_dict()
        # Local held-archive verification only: no device/network contact, so
        # the ladder stays at the local-artifact rung (RALPH 9F/9H contract).
        payload["proof_ladder_state"] = "local_artifact_only"
        payload["proof_scope"] = "local-held-xilinx-media-verification-only"
        success = True
    except (XilinxHeldMediaError, OSError, ValueError) as exc:
        payload = {
            "board_target": str(getattr(args, "target", "")),
            "state": "refused",
            "route_class": "vendor-media-evidence-only",
            "success": False,
            "analysis_authorized": False,
            "materialization_authorized": False,
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "dcent_payload_substitution_authorized": False,
            "dcent_install_authorized": False,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
            "execution_state": "not_started",
            "message": str(exc),
        }
        success = False

    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = dict(payload)
        for key, value in tuple(flat.items()):
            if isinstance(value, (list, tuple, dict)):
                flat[key] = json.dumps(value, sort_keys=True)
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        color = "yellow" if success else "red"
        console.print(f"[{color}]{payload.get('state', 'refused')}[/{color}]")
        console.print(f"  target: {payload.get('board_target', args.target)}")
        console.print("  device/network contact: none")
        console.print("  extraction/materialization/write/install authority: false")
        if payload.get("archive_sha256"):
            console.print(f"  archive sha256: {payload['archive_sha256']}")
        for blocker in payload.get("blockers", []):
            console.print(f"  [yellow]proof boundary:[/yellow] {blocker}")
        if payload.get("message"):
            console.print(f"  {payload['message']}")
    return 0 if success else 2


_ARTIFACT_COMPATIBILITY_INVARIANT = (
    "SHA256 equality identifies byte-identical artifacts only; it does not establish "
    "miner-model, control-board, SoC, boot-selector, or NAND-layout compatibility."
)


def _inventory_proof_fields(
    digest: str,
    *,
    artifact_kind: str,
    lineage: str,
    signature_trust: str,
    installer_semantics: str,
) -> dict:
    return {
        "artifact_sha256": digest,
        "canonical_artifact_id": f"{artifact_kind}:sha256:{digest}",
        "alias_of": "",
        "artifact_compatibility_invariant": _ARTIFACT_COMPATIBILITY_INVARIANT,
        "artifact_lineage_state": lineage,
        "signature_trust_state": signature_trust,
        "installer_semantics_state": installer_semantics,
        "console_proof_state": "absent-no-retained-target-console-transcript",
        "external_media_write_authorized": False,
        "operator_boot_authorized": False,
        "vendor_nand_execution_authorized": False,
        "dcent_payload_substitution_authorized": False,
        "dcent_install_authorized": False,
        "persistent_install_authorized": False,
    }


def _mark_inventory_digest_aliases(rows: list[dict]) -> None:
    by_artifact: dict[str, list[dict]] = {}
    for row in rows:
        by_artifact.setdefault(str(row["canonical_artifact_id"]), []).append(row)
    for duplicates in by_artifact.values():
        if len(duplicates) < 2:
            continue
        canonical = min(
            duplicates,
            key=lambda row: (
                0 if str(row["target"]).startswith("am2-xil-") else 1,
                str(row["target"]),
            ),
        )
        for row in duplicates:
            if row is not canonical:
                # alias_of is an inventory-row relationship only.  The
                # compatibility invariant explicitly forbids interpreting it
                # as cross-model or cross-controller hardware compatibility.
                row["alias_of"] = canonical["target"]


def run_list(args: argparse.Namespace) -> None:
    console = Console()
    fmt = _fmt(args)
    rows: list[dict] = []
    evidence_rows: list[dict] = []
    for target, spec in sorted(RECOVERY_MEDIA_SPECS.items()):
        rows.append(
            {
                "inventory_class": "recovery-artifact",
                "materialization_authorized": True,
                "target": target,
                "registered": True,
                "registered_policy_target": False,
                "sku": spec.sku,
                "recovery_maturity_claim": spec.recovery_maturity_claim,
                "rank38_followable": False,
                "note": spec.note,
                **_inventory_proof_fields(
                    spec.image_sha256,
                    artifact_kind="vendor-recovery-image",
                    lineage="recovery-media-spec-and-image-sha256-pinned",
                    signature_trust="not-established-by-recovery-inventory",
                    installer_semantics="verbatim vendor image; runtime NAND semantics not proven here",
                ),
            }
        )
    for target, spec in sorted(EXTRA_ZYNQ_MEDIA_SPECS.items()):
        rows.append(
            {
                "inventory_class": "recovery-artifact",
                "materialization_authorized": True,
                "target": target,
                "registered": False,
                "registered_policy_target": False,
                "sku": spec.sku,
                "recovery_maturity_claim": spec.recovery_maturity_claim or "(none)",
                "rank38_followable": False,
                "note": spec.note,
                **_inventory_proof_fields(
                    spec.image_sha256,
                    artifact_kind="vendor-recovery-image",
                    lineage="extra-recovery-media-spec-and-image-sha256-pinned",
                    signature_trust="not-established-by-recovery-inventory",
                    installer_semantics="verbatim vendor image; runtime NAND semantics not proven here",
                ),
            }
        )
    for target, profile in sorted(AM2_XILINX_RECOVERY_PROFILES.items()):
        row = {
            "inventory_class": "recovery-artifact",
            "materialization_authorized": bool(profile.image_sha256),
            "target": target,
            "registered": False,
            "registered_policy_target": False,
            "sku": profile.model,
            "recovery_maturity_claim": "exact-vendor-recovery-artifact",
            "rank38_followable": False,
            "note": (
                "Target-bound vendor bytes; no DCENT payload substitution or "
                "block-device writer; no retained target console proof."
            ),
            **_inventory_proof_fields(
                profile.image_sha256 or profile.archive_sha256,
                artifact_kind=(
                    "vendor-recovery-image" if profile.image_sha256 else "vendor-recovery-source"
                ),
                lineage=(
                    "outer/profile and inner image SHA256 pinned"
                    if profile.image_sha256
                    else "exact loose-source archive SHA256 pinned"
                ),
                signature_trust=(
                    "detached signature bytes pinned; trust root and crypto verification absent"
                    if profile.image_sha256
                    else "not established by recovery analyzer"
                ),
                installer_semantics=(
                    "MBR/FAT artifacts known; update/NAND execution semantics unverified"
                    if profile.image_sha256
                    else "incomplete loose files; no self-contained recovery semantics"
                ),
            ),
        }
        if profile.image_sha256:
            rows.append(row)
        else:
            row.update(
                {
                    "inventory_class": "evidence-only",
                    "materialization_authorized": False,
                    "recovery_maturity_claim": "exact-loose-files-analysis-only",
                    "rank38_followable": False,
                    "note": (
                        "Exact target-bound loose vendor inputs; BOOT.bin/FSBL is "
                        "missing, so no recovery image can be materialized."
                    ),
                }
            )
            evidence_rows.append(row)
    for profile in held_xilinx_media_profiles():
        if profile.board_target in AM2_XILINX_RECOVERY_PROFILES:
            # The exact inner disk/MBR/FAT/artifact contract is now verified
            # by the recovery analyzer, so this target belongs in the
            # materializable recovery inventory above rather than being
            # duplicated as outer-archive evidence only.
            continue
        evidence_rows.append(
            {
                "inventory_class": "evidence-only",
                "materialization_authorized": False,
                "target": profile.board_target,
                "registered": False,
                "registered_policy_target": profile.registered_policy_target,
                "sku": profile.model,
                "recovery_maturity_claim": "held-vendor-archive-analysis-only",
                "rank38_followable": False,
                "note": (
                    "Exact held archive identity and outer metadata only; no extraction, "
                    "materialization, boot, payload substitution, or install authority."
                ),
                **_inventory_proof_fields(
                    profile.sha256,
                    artifact_kind="vendor-recovery-source",
                    lineage="outer held archive SHA256 and metadata pinned",
                    signature_trust="not inspected",
                    installer_semantics="not inspected",
                ),
            }
        )

    _mark_inventory_digest_aliases(rows + evidence_rows)

    if fmt == "json":
        print(json.dumps({"producible": rows, "evidence_only": evidence_rows}, indent=2))
        return
    if fmt == "csv":
        combined = rows + evidence_rows
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(combined[0].keys()))
        writer.writeheader()
        writer.writerows(combined)
        print(out.getvalue().rstrip())
        return

    table = Table(title="Recovery media — producible targets (held bytes)")
    table.add_column("Target", style="cyan")
    table.add_column("Registered")
    table.add_column("Donor SKU")
    table.add_column("Maturity claim")
    table.add_column("rank38")
    for r in rows:
        table.add_row(
            str(r["target"]),
            "yes" if r["registered"] else "no",
            str(r["sku"]),
            str(r["recovery_maturity_claim"]),
            "followable" if r["rank38_followable"] else "no",
        )
    console.print(table)
    evidence_table = Table(title="Held Xilinx archives — evidence only (no output)")
    evidence_table.add_column("Target", style="cyan")
    evidence_table.add_column("Donor SKU")
    evidence_table.add_column("Proof ceiling")
    for row in evidence_rows:
        evidence_table.add_row(
            str(row["target"]),
            str(row["sku"]),
            str(row["recovery_maturity_claim"]),
        )
    console.print(evidence_table)
    console.print(
        "[dim]This producer has no pinned verbatim images for Amlogic, CVitek or BCB100. "
        "Use `dcent recovery media am3-s21` for the signed S21 management-media verification route. "
        "am1-s9 and am2-s17p select held vendor SD images. Classic Zynq "
        "am1-s9i/am1-s9j select the am1-s9 artifact; S9 SE/S9k C43 "
        "profiles are separate. Held/written media is not witnessed boot or DCENT_OS installation. "
        "am3-bb is already EvidenceOnly via the SD-payload path.[/dim]"
    )
