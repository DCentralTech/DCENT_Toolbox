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

import json
import asyncio

from dcent_toolbox.cli.commands import (
    build as cli_build,
    package as cli_package,
    sdcard as cli_sdcard,
    unpack as cli_unpack,
)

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
        ArgSpec("path", "path", required=True, description="Local package or manifest path"),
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


_NATIVE_SD_FILES_SPEC = ToolSpec(
    name="native-sd-files",
    title="Prepare or update native SD image files",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("model", "choice", required=True,
                choices=tuple(_NATIVE_SD_MODELS),
                description="Exact model of the local image"),
        ArgSpec("action", "choice", required=True, default="inspect",
                choices=("inspect", "prepare", "update", "recovery-copy"),
                description="Recovery-copy creates a fresh image with empty data"),
        ArgSpec("image", "path", required=True,
                description="Candidate .img with its adjacent manifest, or its folder"),
        ArgSpec("current_image", "path", description="Current offline .img snapshot and original manifest; update only"),
        ArgSpec("output", "path", description="New host output folder; leave empty for inspect"),
    ),
    description="Native S9i/S9j, S9 SE/S9k, S15/T15, S17-family and S19 Pro image preparation, data-preserving update and fresh recovery copy. No physical card writes.",
    category="firmware",
)


async def _run_native_sd_files(*, targets, args, plan_only, on_log):
    from dcent_toolbox.core import native_sd_journey as journey

    def perform():
        if targets:
            raise ValueError("Local SD files do not use miner targets")
        request = dict(board_target=journey.MODELS.get(args.get("model")), action=args.get("action"),
                       image=args.get("image"), current_image=args.get("current_image"), output=args.get("output"))
        if plan_only:
            return journey.plan_native_sd(**request), None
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
    text = journey.describe_plan(plan)
    if report and plan["selection"]["output"]:
        text += "\n\nPrepared image: " + report["output_image"]
        text += "\nKeep the image, adjacent manifest and toolbox-preparation.json together."
    return make_result(ok=True, proof_ladder_state="local_artifact_only", proof_scope="local_artifact_only",
                       summary="Local SD image review ready" if plan_only else "Local SD file operation completed",
                       rows=[{"plan": plan, "report": report}], raw_output=text, device_contact="none", targets=[])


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
]
