# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware/build wrappers: unpack-analyze, unpack-extract, sdcard-build,
sdcard-validate, sdcard-guide, package-inspect, build.

Firmware-filter rationale (wave 5b):
- Every tool in this file is local-only (``requires_target=False``).
  ``device_contact: none`` is the contract. The DeviceActionMenu filter
  primarily targets ``requires_target=True`` entries — these never
  appear there. We still annotate ``applies_to_firmware=()`` for
  consistency (palette uses the same filter; local entries should
  always show).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from dcent_toolbox.cli.commands import (
    build as cli_build,
    package as cli_package,
    sdcard as cli_sdcard,
    unpack as cli_unpack,
)
from dcent_toolbox.core.config_migration import POOL_SOURCE_FIRMWARES

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    make_result,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# unpack-analyze / unpack-extract
# ---------------------------------------------------------------------------


_UNPACK_ANALYZE_SPEC = ToolSpec(
    name="unpack-analyze",
    title="Analyze a firmware package",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("firmware", "path", required=True, description="Firmware .tar.gz"),
    ),
    description="Local-only firmware analyzer. No device contact.",
    category="firmware",
    applies_to_firmware=(),
)


async def _run_unpack_analyze(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        firmware=args.get("firmware"),
        unpack_action="analyze",
    )
    captured = await call_cli_handler(cli_unpack.run_analyze, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="analysis_complete",
        fallback_scope="local_artifact_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary="Firmware analysis complete",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_UNPACK_EXTRACT_SPEC = ToolSpec(
    name="unpack-extract",
    title="Extract a firmware package",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("firmware", "path", required=True, description="Firmware .tar.gz"),
        ArgSpec("output", "path", description="Output directory"),
        ArgSpec("filter_type", "str", description="Comma-separated filter types"),
    ),
    description="Local-only firmware extractor.",
    category="firmware",
    applies_to_firmware=(),
)


async def _run_unpack_extract(*, targets, args, plan_only, on_log):
    raw_filter = args.get("filter_type")
    if isinstance(raw_filter, str) and raw_filter:
        filter_types = [t.strip() for t in raw_filter.split(",") if t.strip()]
    elif isinstance(raw_filter, list):
        filter_types = list(raw_filter)
    else:
        filter_types = None
    ns = build_namespace(
        firmware=args.get("firmware"),
        output=args.get("output"),
        filter_type=filter_types,
        unpack_action="extract",
    )
    captured = await call_cli_handler(cli_unpack.run_extract, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="extract_complete",
        fallback_scope="local_artifact_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary="Firmware extracted",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# sdcard-build / sdcard-validate / sdcard-guide
# ---------------------------------------------------------------------------


_SDCARD_BUILD_SPEC = ToolSpec(
    name="sdcard-build",
    title="Build bootable SD card image",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("boot_dir", "path", required=True, description="Directory with BOOT.bin + image.ub"),
        ArgSpec("output", "path", default="dcentos-sd.img", description="Output .img"),
        ArgSpec("model", "str", default="S9", description="Target model"),
        ArgSpec("size", "int", default=64, description="Image size in MB"),
    ),
    description="Local-only SD card image builder. Writes a file to disk.",
    category="firmware",
    applies_to_firmware=(),
)


async def _run_sdcard_build(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        boot_dir=args.get("boot_dir"),
        output=args.get("output", "dcentos-sd.img"),
        model=args.get("model", "S9"),
        size=int(args.get("size", 64)),
        sdcard_action="build",
    )
    captured = await call_cli_handler(cli_sdcard.run_build, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="image_built",
        fallback_scope="local_artifact_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"SD image build attempted for {args.get('model', 'S9')}",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_SDCARD_VALIDATE_SPEC = ToolSpec(
    name="sdcard-validate",
    title="Validate SD-card boot files",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("boot_dir", "path", required=True, description="Directory with boot files"),
    ),
    description="Local-only validator; checks required files for SD boot.",
    category="firmware",
    applies_to_firmware=(),
)


async def _run_sdcard_validate(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        boot_dir=args.get("boot_dir"),
        sdcard_action="validate",
    )
    captured = await call_cli_handler(cli_sdcard.run_validate, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="all_files_present",
        fallback_scope="local_artifact_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary="SD boot validation complete",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_SDCARD_GUIDE_SPEC = ToolSpec(
    name="sdcard-guide",
    title="Show SD card boot jumper guide",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("model", "str", default="S9", description="Miner model"),
    ),
    description="Local reference for SD card boot procedure.",
    category="firmware",
    applies_to_firmware=(),
)


async def _run_sdcard_guide(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        model=args.get("model", "S9"),
        sdcard_action="guide",
    )
    captured = await call_cli_handler(cli_sdcard.run_guide, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="guide_displayed",
        fallback_scope="local_reference_only",
    )
    return make_result(
        ok=True,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"Guide for {args.get('model', 'S9')} displayed",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# package-inspect
# ---------------------------------------------------------------------------


_PACKAGE_INSPECT_SPEC = ToolSpec(
    name="package-inspect",
    title="Inspect a local firmware package (no device contact)",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("path", "path", required=True, description="Local package, release folder, or manifest"),
        ArgSpec("release_board_target", "str", description="Exact board for a published release folder"),
    ),
    description="Local-only package inspector. device_contact: none.",
    category="firmware",
    applies_to_firmware=(),
)


def _parse_inspect_report(captured: str) -> dict:
    """Parse the single flat JSON object emitted by
    ``dcent package inspect --json`` (the inspect_package() result).

    run_inspect does NOT print a ``{"results": [...]}`` envelope, so the
    generic parse_json_results/derive_states helpers (which key on
    results/success) cannot see it. Fail closed: return ``{}`` when no
    inspection object with a ``valid`` key is present."""
    text = (captured or "").strip()
    if not text:
        return {}
    try:
        doc = json.loads(text)
        if isinstance(doc, dict) and "valid" in doc:
            return doc
    except Exception:
        pass
    decoder = json.JSONDecoder()
    for start in (i for i, ch in enumerate(text) if ch == "{"):
        try:
            obj, _ = decoder.raw_decode(text[start:])
        except Exception:
            continue
        if isinstance(obj, dict) and "valid" in obj:
            return obj
    return {}


async def _run_package_inspect(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        path=args.get("path"),
        release_board_target=args.get("release_board_target"),
        package_action="inspect",
    )
    captured = await call_cli_handler(cli_package.run_inspect, ns, on_log=on_log)
    # CE-368: run_inspect prints a single FLAT inspect_package() object, not a
    # {"results": [...]} envelope, so the generic parse_json_results/
    # derive_states helpers silently discard the whole report (ok=False for
    # every inspection). Consume the real object and fail closed.
    report = _parse_inspect_report(captured)
    ok = bool(report.get("valid")) if report else False
    # Preserve RALPH proof-ladder vocabulary emitted by the CLI; never
    # invent a stronger term. inspect_package always reports the first
    # rung (local_artifact_only) and device_contact: none.
    state = str(report.get("proof_ladder_state") or "local_artifact_only")
    scope = str(report.get("inspection_scope") or "local_artifact_only")
    rows = [report] if report else []
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Package inspection: valid (device_contact: none)"
            if ok else
            "Package inspection: invalid or unreadable (device_contact: none)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# build
# ---------------------------------------------------------------------------


_BUILD_SPEC = ToolSpec(
    name="build",
    title="Build web-uploadable unlock packages",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("output_dir", "path", description="Output directory (default: packages/)"),
    ),
    description="Local-only builder of bypass/SSH/API/payload packages.",
    category="build",
    applies_to_firmware=(),
)


async def _run_build(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        output_dir=args.get("output_dir"),
        dry_run=plan_only,
    )
    captured = await call_cli_handler(cli_build.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "packages_built",
        fallback_scope="not_target_contacted" if plan_only else "local_artifact_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would build packages" if plan_only
            else "Unlock packages built"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_HOST_PACKAGE_SPEC = ToolSpec(
    name="host-package",
    title="Prepare or recover a local DCENT_OS package",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("model", "choice", required=True,
                choices=("Classic AML (S19j Pro)", "A126 (S19j Pro A)", "Plus120 (S19j Pro+)"),
                description="Exact package model"),
        ArgSpec("action", "choice", required=True, default="inspect",
                choices=("inspect", "prepare-host", "update", "recovery"),
                description="Inspect, prepare local files, update a host copy, or recover its original"),
        ArgSpec("source", "path", required=True,
                description="Seven-file package folder; for recovery, the completed host update folder"),
        ArgSpec("output", "path", description="New host folder (leave empty for inspect)"),
        ArgSpec("original", "path", description="Original seven-file folder, required only for update"),
    ),
    description="Classic/A126/Plus120 local files only. Review exact inputs, prepare, update and recover. No miner contact.",
    category="firmware",
)


async def _run_host_package(*, targets, args, plan_only, on_log):
    from dcent_toolbox.core import host_package_journey as journey

    def perform():
        if targets:
            raise ValueError("Host packages use local folders; clear miner targets for this action")
        target = journey.MODELS.get(args.get("model"))
        plan = journey.plan_host_package(
            board_target=target, action=args.get("action"), source=args.get("source"),
            output=args.get("output"), original=args.get("original"),
        )
        if plan_only:
            return plan, None
        if args.get("_host_package_plan") != plan:
            raise ValueError("Package selection or bytes changed since review; inspect them again")
        return plan, journey.execute_host_package(plan)

    try:
        plan, report = await asyncio.to_thread(perform)
    except (OSError, ValueError, TypeError) as exc:
        return make_result(ok=False, proof_ladder_state="rejected",
                           proof_scope="local_artifact_only", summary=f"Host package refused: {exc}",
                           rows=[], raw_output=str(exc), device_contact="none", targets=[], error=str(exc))
    text = journey.describe_plan(plan)
    if report is not None:
        text += "\n\n" + journey.next_step(plan)
    return make_result(
        ok=True, proof_ladder_state="local_artifact_only", proof_scope="local_artifact_only",
        summary="Host package review ready" if plan_only else f"Host package: {plan['action']} completed",
        rows=[{"plan": plan, "report": report}], raw_output=text, device_contact="none", targets=[],
    )


from dcent_toolbox.core.native_sd_journey import MODELS as _NATIVE_SD_MODELS


_NATIVE_SD_RESUME_ACTIONS = {
    "resume-prepare": "prepare", "resume-update": "update", "resume-recovery-copy": "recovery-copy",
}


_NATIVE_SD_FILES_SPEC = ToolSpec(
    name="native-sd-files",
    title="Inspect, prepare, update or recover native SD image files",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("model", "choice", required=True,
                choices=tuple(_NATIVE_SD_MODELS),
                description="Exact model of the local image"),
        ArgSpec("action", "choice", required=True, default="inspect",
                choices=("inspect", "prepare", "update", "recovery-copy", "historical-recovery-copy", *_NATIVE_SD_RESUME_ACTIONS),
                description="Resume an interrupted signed prepare, retained-DATA update or recovery copy"),
        ArgSpec("image", "path", required=True,
                description="Candidate .img with adjacent metadata, signed ZIP, or release folder"),
        ArgSpec("release_version", "str",
                description="Expected signed release version, or leave blank to discover it"),
        ArgSpec("release_channel", "choice", default="beta", choices=("beta", "stable"),
                description="Expected signed release channel"),
        ArgSpec("expected_image_sha256", "str",
                description="For resume, enter the image SHA-256 from the original release record or signed inspection"),
        ArgSpec("expected_snapshot_selection_sha256", "str",
                description="For resume-update, enter the prior MBR and DATA SHA-256 from the original update review"),
        ArgSpec("current_image", "path", description="Current offline .img snapshot and original manifest; update only"),
        ArgSpec("output", "path", description="Existing host folder for resume, new folder for other writes"),
    ),
    description="Inspect or copy signed current images, and prepare current native SD updates that keep saved settings and identity. Images that qualify for complete data preservation keep the data partition unchanged. The compatible archive format saves a stored daemon copy beside the image. Startup follows the authenticated firmware and its compatibility settings. Use an explicit expected version and configured release authority. Historical native image preparation and recovery copies remain available. No physical card writes.",
    category="firmware",
)


async def _run_native_sd_files(*, targets, args, plan_only, on_log):
    from dcent_toolbox.core import native_sd_journey as journey

    def perform():
        if targets:
            raise ValueError("Local SD files do not use miner targets")
        action = args.get("action")
        if action == "historical-recovery-copy":
            from dcent_toolbox.core import am1_historical_recovery as recovery
            board_target = journey.MODELS.get(args.get("model"))
            image_arg = args.get("image")
            output_arg = args.get("output")
            version_arg = args.get("release_version") or None
            channel_arg = args.get("release_channel") or "beta"
            if not image_arg:
                raise ValueError("Candidate image is required")
            if not output_arg:
                raise ValueError("New output folder is required")
            if plan_only:
                audit = recovery.inspect(image_arg, board_target, version=version_arg, channel=channel_arg)
                return audit, None
            reviewed = args.get("_host_package_plan")
            if not isinstance(reviewed, dict):
                raise ValueError("Review the historical recovery image before copying")
            receipt = recovery.copy_reviewed(
                image_arg, board_target, output_arg,
                reviewed=reviewed, historical_recovery=True,
                version=version_arg, channel=channel_arg,
            )
            return reviewed, receipt
        request = dict(board_target=journey.MODELS.get(args.get("model")),
                       action=_NATIVE_SD_RESUME_ACTIONS.get(action, action),
                       image=args.get("image"), current_image=args.get("current_image"), output=args.get("output"),
                       release_version=args.get("release_version") or None,
                       release_channel=args.get("release_channel") or "beta", resume=action in _NATIVE_SD_RESUME_ACTIONS,
                       expected_image_sha256=args.get("expected_image_sha256") or None,
                       expected_snapshot_selection_sha256=args.get("expected_snapshot_selection_sha256") or None)
        if plan_only:
            return journey.plan_native_sd(review_only=True, **request), None
        plan = args.get("_host_package_plan")
        if not isinstance(plan, dict) or plan.get("selection") != journey.selection(**request):
            raise ValueError("SD image selection changed since review; inspect again")
        return plan, journey.execute_native_sd(plan)

    try:
        plan, report = await asyncio.to_thread(perform)
    except (OSError, ValueError, TypeError) as exc:
        return make_result(ok=False, proof_ladder_state="rejected", proof_scope="local_artifact_only",
                           summary=f"Local SD image refused: {exc}", rows=[], raw_output=str(exc),
                           device_contact="none", targets=[], error=str(exc))
    if args.get("action") == "historical-recovery-copy":
        text = plan["warning"]
        if report is not None:
            text += "\n\nHistorical recovery copy: " + report["output_image"]
    else:
        text = journey.describe_plan(plan)
        if report and plan["selection"]["output"]:
            text += "\n\nPrepared image: " + report["output_image"]
            if report.get("state") == "signed_current_sd_update_prepared":
                text += ("\nKeep the whole update folder together, including the original signed release manifest, "
                         "pristine data snapshot, signatures and update receipt.")
            elif report.get("preparation_receipt"):
                text += "\nKeep the prepared image folder together. Local copy receipt: " + report["preparation_receipt"]
            else:
                text += "\nKeep the image, adjacent manifest and toolbox-preparation.json together."
    return make_result(ok=True, proof_ladder_state="local_artifact_only", proof_scope="local_artifact_only",
                       summary="Local SD image review ready" if plan_only else "Local SD file operation completed",
                       rows=[{"plan": plan, "report": report}], raw_output=text, device_contact="none", targets=[])


_NATIVE_SD_FIRST_BOOT_SPEC = ToolSpec(
    name="native-sd-first-boot",
    title="Set pools and network for first SD boot",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("model", "choice", required=True, choices=tuple(_NATIVE_SD_MODELS),
                description="Exact model of the local image"),
        ArgSpec("image", "path", required=True, description="Original signed .img, signed ZIP, or release folder"),
        ArgSpec("release_version", "str", required=True, description="Expected signed release version"),
        ArgSpec("release_channel", "choice", default="beta", choices=("beta", "stable"),
                description="Expected signed release channel"),
        ArgSpec("output", "path", required=True, description="New local folder under a private, owned parent"),
        ArgSpec("pools", "path", description="Optional configuration file containing pools to import"),
        ArgSpec("source_firmware", "choice", default="stock", choices=POOL_SOURCE_FIRMWARES,
                description="Firmware that exported the pool configuration"),
        ArgSpec("network_mode", "choice", default="image-default",
                choices=("image-default", "dhcp", "static", "stock"), description="First-boot network settings"),
        ArgSpec("network", "path", description="Network file for static (IP/MASK/GW/DNS) or stock (network.conf)"),
    ),
    description="Review imported settings and prepare a fresh local SD image for the selected signed release.",
    category="firmware",
)


async def _run_native_sd_first_boot(*, targets, args, plan_only, on_log):
    from dcent_toolbox.core import current_sd_first_boot, native_sd_journey as journey

    def perform():
        if targets:
            raise ValueError("First-boot image preparation uses local files. Clear miner targets.")
        version = args.get("release_version")
        if not version:
            raise ValueError("Enter the expected release version")
        chosen = journey.selection(
            board_target=journey.MODELS.get(args.get("model")), action="prepare",
            image=args.get("image"), output=args.get("output"), release_version=version,
            release_channel=args.get("release_channel") or "beta",
        )
        mode = args.get("network_mode") or "image-default"
        network = args.get("network")
        if mode not in ("image-default", "dhcp", "static", "stock"):
            raise ValueError("Choose a first-boot network mode")
        if bool(network) != (mode in ("static", "stock")):
            raise ValueError("Provide a network file only for static or stock network settings")
        pools = args.get("pools")
        options = dict(
            version=version, channel=chosen["release_channel"],
            pools=journey._path(pools, "Pool configuration") if pools else None,
            source_firmware=args.get("source_firmware") or "stock",
            network=journey._path(network, "Network configuration") if network else None,
            network_format="stock" if mode == "stock" else "static", dhcp=mode == "dhcp",
        )
        output = Path(chosen["output"])
        if output.exists() or not output.parent.is_dir():
            raise ValueError("Choose a new output folder under an existing parent")
        image, board_target = chosen["image"], chosen["board_target"]
        selection = {"image": image, "board_target": board_target, "output": str(output), **options}
        if plan_only:
            inspection = current_sd_first_boot.prepare_first_boot(image, board_target, **options)
            return {"selection": selection, "inspection": inspection}, None
        plan = args.get("_host_package_plan")
        if (not isinstance(plan, dict) or plan.get("selection") != selection
                or not isinstance(plan.get("inspection"), dict)):
            raise ValueError("First-boot selection changed since review. Review the settings again.")
        report = current_sd_first_boot.prepare_first_boot(
            image, board_target, **options, output=output, expected=plan["inspection"],
        )
        return plan, report

    try:
        plan, report = await asyncio.to_thread(perform)
    except (OSError, ValueError, TypeError) as exc:
        return make_result(ok=False, proof_ladder_state="rejected", proof_scope="local_artifact_only",
                           summary=f"First-boot preparation refused: {exc}", rows=[], raw_output=str(exc),
                           device_contact="none", targets=[], error=str(exc))

    observed = plan["inspection"]
    network_label = {"signed_default": "release default", "dhcp": "DHCP", "static": "static"}
    lines = [
        f"{observed['board_target']} · release {observed['version']} ({observed['channel']})",
        f"Source image: {observed['image_path']}",
        f"Pools to import: {observed['pool_count']}",
        f"First-boot network: {network_label[observed['network_mode']]}",
        f"New local folder: {plan['selection']['output']}",
        *observed.get("pool_import_warnings", ()),
    ]
    if report is not None:
        command = journey.signed_sd_install_command(
            report["output_image"], observed["board_target"], observed["version"], observed["channel"],
        )
        lines.extend([
            f"Prepared image: {report['output_image']}",
            "Keep the prepared image and its adjacent files together.",
            f"Validate the prepared image with: {command}",
        ])
    return make_result(
        ok=True, proof_ladder_state="local_artifact_only", proof_scope="local_artifact_only",
        summary="First-boot settings ready for review" if plan_only else "First-boot SD image prepared",
        rows=[{"plan": plan, "report": report}], raw_output="\n".join(lines), device_contact="none", targets=[],
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_UNPACK_ANALYZE_SPEC, _run_unpack_analyze),
    ToolEntry(_UNPACK_EXTRACT_SPEC, _run_unpack_extract),
    ToolEntry(_SDCARD_BUILD_SPEC, _run_sdcard_build),
    ToolEntry(_SDCARD_VALIDATE_SPEC, _run_sdcard_validate),
    ToolEntry(_SDCARD_GUIDE_SPEC, _run_sdcard_guide),
    ToolEntry(_PACKAGE_INSPECT_SPEC, _run_package_inspect),
    ToolEntry(_BUILD_SPEC, _run_build),
    ToolEntry(_HOST_PACKAGE_SPEC, _run_host_package),
    ToolEntry(_NATIVE_SD_FILES_SPEC, _run_native_sd_files),
    ToolEntry(_NATIVE_SD_FIRST_BOOT_SPEC, _run_native_sd_first_boot),
]
