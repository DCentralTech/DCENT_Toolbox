# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Additional Tool Bridge wrappers for CLI families added after wave 5b.

This module closes the remaining command-surface gaps between the CLI
registry and the TUI palette:

* DCENT_axe fun/status: achievements, creature, stats-snapshot.
* ESP32 dev loop: build-flash, OTA version check.
* Local release/profile tooling: changelog, import-profile.
* Local reverse-engineering helpers: extract-bmu, verify-bmu,
  decrypt-bmu-s21, pvt-show, pvt-validate.

The wrappers call the existing CLI handlers or direct helper functions.
They do not reimplement command logic.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    achievements as cli_achievements,
    backup as cli_backup,
    bmu as cli_bmu,
    build_flash as cli_build_flash,
    changelog as cli_changelog,
    creature as cli_creature,
    import_profile as cli_import_profile,
    ota as cli_ota,
    pvt as cli_pvt,
    sdcard as cli_sdcard,
    stats as cli_stats,
)

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    make_result,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


def _first_json_doc(text: str) -> dict[str, Any] | list[Any] | None:
    """Best-effort parse of the first JSON document in mixed CLI output."""
    raw = (text or "").strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        pass
    decoder = json.JSONDecoder()
    for idx, ch in enumerate(raw):
        if ch not in "[{":
            continue
        try:
            obj, _ = decoder.raw_decode(raw[idx:])
            return obj
        except Exception:
            continue
    return None


def _rows_from_json_doc(doc: dict[str, Any] | list[Any] | None) -> list[dict]:
    if isinstance(doc, list):
        return [v for v in doc if isinstance(v, dict)]
    if isinstance(doc, dict):
        for key in ("results", "rows", "entries", "payloads", "ecdsa"):
            val = doc.get(key)
            if isinstance(val, list):
                return [v for v in val if isinstance(v, dict)]
        return [doc]
    return []


def _handler_with_input(
    handler: Callable[[Any], Any],
    response: str,
) -> Callable[[Any], Any]:
    """Wrap a CLI handler with a scoped ``input()`` override.

    Uses unittest.mock.patch so the override is re-entrant-safe: each call
    holds its own lock and restores builtins.input on exit, preventing a
    concurrency race when two fleet threads call this simultaneously.
    """
    def _wrapped(ns: Any) -> Any:
        from unittest.mock import patch

        with patch("builtins.input", return_value=response):
            return handler(ns)

    return _wrapped


# ---------------------------------------------------------------------------
# DCENT_axe status / personality commands
# ---------------------------------------------------------------------------


_STATS_SNAPSHOT_SPEC = ToolSpec(
    name="stats-snapshot",
    title="BitAxe stats snapshot",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "no_sats",
            "bool",
            default=True,
            description="Skip sats/day estimate (avoids external API)",
        ),
    ),
    description=(
        "One-shot `dcent stats` snapshot: hashrate, temps, shares, pool, "
        "firmware and optional sats/day estimate."
    ),
    category="diagnostics",
    applies_to_firmware=("bitaxe",),
)


async def _run_stats_snapshot(*, targets, args, plan_only, on_log):
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="stats-snapshot requires a target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    target = targets[0]
    ns = build_namespace(
        ip=target,
        live=False,
        interval=float(args.get("interval", 1.0)),
        no_sats=bool(args.get("no_sats", True)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_stats.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="stats_observed",
        fallback_scope="target_observed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"Stats snapshot read from {target}",
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=[target],
    )


_ACHIEVEMENTS_SPEC = ToolSpec(
    name="achievements",
    title="DCENT_axe achievement board",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    args=(),
    description=(
        "Read the DCENT_axe achievement API, falling back to inferred "
        "progress from mining stats when the dedicated endpoint is absent."
    ),
    category="diagnostics",
    applies_to_firmware=("bitaxe",),
)


async def _run_achievements(*, targets, args, plan_only, on_log):
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="achievements requires a target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    target = targets[0]
    ns = build_namespace(target=target, json_output=True)
    captured = await call_cli_handler(cli_achievements.run, ns, on_log=on_log)
    rows = _rows_from_json_doc(_first_json_doc(captured))
    ok = bool(rows)
    return make_result(
        ok=ok,
        proof_ladder_state="achievements_observed" if ok else "target_unreachable",
        proof_scope="target_observed" if ok else "target_unreachable",
        summary=(
            f"Achievement board read from {target}"
            if ok else f"No achievement data from {target}"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=[target],
    )


_CREATURE_SPEC = ToolSpec(
    name="creature",
    title="DCENT_axe mining mood view",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "no_color",
            "bool",
            default=False,
            description="Plain terminal output without Rich colors",
        ),
    ),
    description=(
        "Show the DCENT_axe mining mood panel derived from creature API "
        "state and live miner stats."
    ),
    category="diagnostics",
    applies_to_firmware=("bitaxe",),
)


async def _run_creature(*, targets, args, plan_only, on_log):
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="creature requires a target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    target = targets[0]
    ns = build_namespace(target=target, no_color=bool(args.get("no_color", False)))
    captured = await call_cli_handler(cli_creature.run, ns, on_log=on_log)
    ok = bool(captured.strip()) and "Could not connect" not in captured
    return make_result(
        ok=ok,
        proof_ladder_state="creature_observed" if ok else "target_unreachable",
        proof_scope="target_observed" if ok else "target_unreachable",
        summary=(
            f"Creature mood rendered for {target}"
            if ok else f"No creature/system data from {target}"
        ),
        rows=[],
        raw_output=captured,
        device_contact="read",
        targets=[target],
    )


# ---------------------------------------------------------------------------
# ESP32 dev / OTA support
# ---------------------------------------------------------------------------


_BUILD_FLASH_SPEC = ToolSpec(
    name="build-flash",
    title="ESP32 build -> flash -> reset dev loop",
    risk="destructive",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("accept_ds4432u_risk", "str", description="DS4432U device and image scope from the plan"),
        ArgSpec("port", "str", required=True, description="Serial port (COM3 / /dev/ttyUSB0)"),
        ArgSpec("firmware", "path", description="Explicit firmware .bin path"),
        ArgSpec("build_dir", "path", default=".", description="Build directory to scan for .bin"),
        ArgSpec("baud", "int", default=115200, description="Serial reset baud"),
        ArgSpec("flash_baud", "int", default=460800, description="esptool flash baud"),
        ArgSpec("erase", "bool", default=False, description="Erase flash before writing"),
    ),
    description=(
        "Local USB dev loop. TUI forces --no-monitor after flashing so the "
        "command cannot hang; use `monitor` for bounded serial capture."
    ),
    category="install",
    applies_to_firmware=("bitaxe",),
)


def _resolve_build_flash_firmware(firmware: Optional[str], build_dir: Optional[str]):
    """Resolve the firmware path the same way ``build_flash.run`` would.

    Returns the explicit ``--firmware`` when it exists, otherwise the
    auto-detected best ``.bin`` in ``build_dir``. ``None`` when nothing resolves
    (the CLI handler then fails closed on the missing artifact).
    """
    from pathlib import Path

    if firmware:
        candidate = Path(firmware)
        return candidate if candidate.exists() else None
    base = Path(build_dir or ".")
    try:
        base = base.resolve()
    except OSError:
        return None
    if not base.exists():
        return None
    return cli_build_flash._find_firmware(base)


async def _run_build_flash(*, targets, args, plan_only, on_log):
    port = args.get("port")
    if not port:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="build-flash requires a serial port",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing port",
        )

    # Strict fail-closed ESP signed-manifest gate. The TUI surfaces NO unsigned
    # override (mirrors the axe-flash-usb wrapper): resolve the firmware the same
    # way the CLI does, then require a discoverable + Ed25519-verified companion
    # signed manifest before ANY USB flash is attempted (plan or execute).
    from dcent_toolbox.tui.tools.wrappers.axe import (
        _rail_warning, _validate_dcentaxe_usb_factory_payload,
    )

    resolved = _resolve_build_flash_firmware(args.get("firmware"), args.get("build_dir", "."))
    if resolved is not None:
        gate_ok, gate_detail = _validate_dcentaxe_usb_factory_payload(resolved)
        if not gate_ok:
            return make_result(
                ok=False,
                proof_ladder_state="failed_before_upload",
                proof_scope="not_target_contacted",
                summary=gate_detail,
                rows=[],
                raw_output=gate_detail,
                device_contact="none",
                targets=[port],
                error=gate_detail,
            )

    if plan_only:
        risk = _rail_warning(resolved, "factory", port, args) if resolved else None
        return make_result(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary=f"Plan: would flash ESP32 firmware over {port}" + (" " + risk.detail() if risk else ""),
            rows=[{"port": port, "firmware": args.get("firmware"), "success": True,
                   **(risk.fields() if risk else {})}],
            raw_output="",
            device_contact="none",
            targets=[port],
        )
    ns = build_namespace(
        port=port,
        build_dir=args.get("build_dir", "."),
        accept_ds4432u_risk=args.get("accept_ds4432u_risk") or (),
        baud=int(args.get("baud", 115200)),
        flash_baud=int(args.get("flash_baud", 460800)),
        firmware=args.get("firmware"),
        erase=bool(args.get("erase", False)),
        no_monitor=True,
        yes=True,
    )
    captured = await call_cli_handler(cli_build_flash.run, ns, on_log=on_log)
    lower = captured.lower()
    ok = "done" in lower and "flash failed" not in lower and "not found" not in lower
    return make_result(
        ok=ok,
        proof_ladder_state="completed" if ok else "failed_before_upload",
        proof_scope="local_usb_flash_attempted" if ok else "local_artifact_unreadable",
        summary=(
            f"ESP32 serial flash tool returned done on {port}"
            if ok else f"ESP32 flash did not complete on {port}"
        ),
        rows=[],
        raw_output=captured,
        device_contact="destructive",
        targets=[port],
    )


_OTA_CHECK_SPEC = ToolSpec(
    name="ota-check",
    title="Check BitAxe OTA firmware version",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=False,
    args=(
        ArgSpec("concurrency", "int", default=10, description="Max concurrent checks"),
    ),
    description=(
        "Read current firmware metadata from /api/system/update/metadata "
        "or /api/system/info. No upload."
    ),
    category="recon",
    applies_to_firmware=("bitaxe",),
)


async def _run_ota_check(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        concurrency=int(args.get("concurrency", 10)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_ota.run_check, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="metadata_observed",
        fallback_scope="target_observed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"OTA metadata checked across {len(targets)} target(s)",
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# Local changelog / profile importer
# ---------------------------------------------------------------------------


_CHANGELOG_SPEC = ToolSpec(
    name="changelog",
    title="Show firmware changelog / release notes",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("version", "str", description="Specific version (v0.2.1)"),
        ArgSpec("since", "str", description="Show versions after this version"),
        ArgSpec("show_all", "bool", default=False, description="Show all entries"),
        ArgSpec("changelog_path", "path", description="Local CHANGELOG.md path"),
        ArgSpec("brief", "bool", default=False, description="One-line summary per version"),
    ),
    description=(
        "Load release notes from a local changelog, GitHub releases, or "
        "the bundled fallback and report the source proof scope."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_changelog(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        version=args.get("version"),
        since=args.get("since"),
        show_all=bool(args.get("show_all", False)),
        changelog_path=args.get("changelog_path"),
        brief=bool(args.get("brief", False)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_changelog.run, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    state = "entries_loaded"
    scope = "local_reference_only"
    ok = bool(rows)
    if isinstance(doc, dict):
        state = str(doc.get("changelog_state", state))
        scope = str(doc.get("proof_scope", scope))
        ok = state == "entries_loaded"
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"Changelog loaded ({len(rows)} entr{'y' if len(rows) == 1 else 'ies'})",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


def _import_ns(args: dict[str, Any], subcommand: str, *, plan_only: bool) -> Any:
    source = args.get("source")
    tarball_argv = [source] if subcommand == "apply" else [subcommand, source]
    return build_namespace(
        tarball_argv=tarball_argv,
        output=args.get("output", "/etc/dcentrald/profiles.d/operator/"),
        miner_model=args.get("miner_model"),
        format="json",
        yes=True,
        dry_run=plan_only,
        accept_degraded_hardware=bool(args.get("accept_degraded_hardware", False)),
        dump_output=args.get("dump_output"),
    )


_IMPORT_PREVIEW_SPEC = ToolSpec(
    name="import-profile-preview",
    title="Preview Bitmain stock profile import",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("source", "path", required=True, description="Stock firmware tarball or extraction dir"),
        ArgSpec("miner_model", "str", description="Override miner_model token"),
    ),
    description=(
        "Local-only parse of Bitmain stock levels.json into DCENT_OS "
        "ProfileBundle shape. Writes nothing."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_import_preview(*, targets, args, plan_only, on_log):
    captured = await call_cli_handler(
        cli_import_profile.run,
        _import_ns(args, "preview", plan_only=False),
        on_log=on_log,
    )
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="local_artifact_only",
        fallback_scope="local_artifact_parsed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary="Profile import preview complete",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_IMPORT_APPLY_SPEC = ToolSpec(
    name="import-profile-apply",
    title="Import Bitmain stock profile bundle",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("source", "path", required=True, description="Stock firmware tarball or extraction dir"),
        ArgSpec("output", "path", default="/etc/dcentrald/profiles.d/operator/", description="Output directory"),
        ArgSpec("miner_model", "str", description="Override miner_model token"),
        ArgSpec(
            "accept_degraded_hardware",
            "bool",
            default=False,
            description="Acknowledge fw=0x86-tainted source firmware caveat",
        ),
    ),
    description=(
        "Parse Bitmain stock levels.json and write DCENT_OS ProfileBundle "
        "JSON files locally. Never contacts a miner."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_import_apply(*, targets, args, plan_only, on_log):
    captured = await call_cli_handler(
        cli_import_profile.run,
        _import_ns(args, "apply", plan_only=plan_only),
        on_log=on_log,
    )
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "local_artifact_only",
        fallback_scope="not_target_contacted" if plan_only else "local_artifact_parsed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would import profile bundle"
            if plan_only else "Profile bundle import complete"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_IMPORT_DUMP_SPEC = ToolSpec(
    name="import-profile-dump-source",
    title="Dump raw Bitmain levels.json source",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("source", "path", required=True, description="Stock firmware tarball or extraction dir"),
        ArgSpec("output", "path", required=True, description="Output JSON path"),
    ),
    description=(
        "Extract raw levels.json from a Bitmain stock firmware source into "
        "a local file for offline analysis."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_import_dump(*, targets, args, plan_only, on_log):
    ns = _import_ns(
        {"source": args.get("source"), "output": args.get("output"), "dump_output": args.get("output")},
        "dump-source",
        plan_only=False,
    )
    captured = await call_cli_handler(cli_import_profile.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="local_artifact_only",
        fallback_scope="local_artifact_parsed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary="Raw levels.json dump complete",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# BMU / PVT local RE helpers
# ---------------------------------------------------------------------------


_EXTRACT_BMU_SPEC = ToolSpec(
    name="extract-bmu",
    title="Extract Bitmain BMU partitions",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("bmu_path", "path", required=True, description="Path to .bmu container"),
        ArgSpec("output_dir", "path", description="Output directory"),
    ),
    description=(
        "Local-only BMU parser/extractor. Writes partition payloads to "
        "disk verbatim; encrypted payloads stay encrypted."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_extract_bmu(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        bmu_path=args.get("bmu_path"),
        output_dir=args.get("output_dir"),
        output_format="json",
    )
    captured = await call_cli_handler(cli_bmu.run_extract, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    ok = isinstance(doc, dict) and bool(doc.get("extracted_files"))
    return make_result(
        ok=ok,
        proof_ladder_state="local_artifact_only" if ok else "failed",
        proof_scope="local_artifact_only" if ok else "local_artifact_unreadable",
        summary="BMU partitions extracted" if ok else "BMU extraction failed",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_VERIFY_BMU_SPEC = ToolSpec(
    name="verify-bmu",
    title="Verify BMU / VNish signature chain",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("bmu_path", "path", required=True, description="Path to .bmu or .SIG"),
        ArgSpec("scheme", "choice", default="auto", choices=("auto", "rsa2048", "ecdsa_p256_4x"), description="Signature scheme"),
        ArgSpec("miner_pem", "path", description="Optional miner.pem for RSA layer 1"),
        ArgSpec("miner_pem_sig", "path", description="Optional miner.pem.sig for RSA layer 1"),
        ArgSpec("payload", "path", description="Payload for VNish .SIG verification"),
        ArgSpec("threshold", "int", default=2, description="ECDSA k-of-4 threshold"),
    ),
    description=(
        "Local-only firmware signature inspection. No network or device "
        "contact."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_verify_bmu(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        bmu_path=args.get("bmu_path"),
        scheme=args.get("scheme", "auto"),
        miner_pem=args.get("miner_pem"),
        miner_pem_sig=args.get("miner_pem_sig"),
        payload=args.get("payload"),
        threshold=int(args.get("threshold", 2)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_bmu.run_verify, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    overall = doc.get("overall") if isinstance(doc, dict) else None
    ok = bool(overall) and str(overall).startswith(("PASS", "WARN", "INCOMPLETE"))
    return make_result(
        ok=ok,
        proof_ladder_state="local_artifact_only" if overall else "failed",
        proof_scope="local_artifact_only" if overall else "local_artifact_unreadable",
        summary=f"BMU verification overall={overall or 'unknown'}",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_DECRYPT_BMU_S21_SPEC = ToolSpec(
    name="decrypt-bmu-s21",
    title="Parse S21 AMLSECU BMU container",
    risk="lab",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("bmu_path", "path", required=True, description="Path to S21 AMLSECU .bmu"),
        ArgSpec(
            "acknowledged_extract_only",
            "bool",
            default=False,
            description="Required: acknowledge parse-only/no-decrypt/no-AMLCtrl-install boundary",
        ),
    ),
    description=(
        "Local-only AMLSECU structure parser. Does not decrypt without an "
        "operator key and does not enable AMLCtrl installs."
    ),
    category="firmware",
    applies_to_firmware=(),
)


async def _run_decrypt_bmu_s21(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        bmu_path=args.get("bmu_path"),
        acknowledged_extract_only=bool(args.get("acknowledged_extract_only", False)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_bmu.run_decrypt_s21, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    overall = doc.get("overall") if isinstance(doc, dict) else None
    ok = overall == "PARSED_EXTRACT_ONLY"
    return make_result(
        ok=ok,
        proof_ladder_state="local_artifact_only" if ok else "failed",
        proof_scope="local_artifact_only" if ok else "local_artifact_unreadable",
        summary=f"S21 AMLSECU parse overall={overall or 'unknown'}",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


_PVT_SHOW_SPEC = ToolSpec(
    name="pvt-show",
    title="Show PVT envelope for a SKU",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("sku", "str", required=True, description="BHB42xxx SKU id"),
        ArgSpec("miner_ip", "ip", description="Optional miner IP for live dcentrald PVT table"),
        ArgSpec("timeout", "float", default=10.0, description="HTTP timeout for miner_ip"),
    ),
    description=(
        "Show local PVT envelope data, or read /api/miner/pvt-table when "
        "miner_ip is supplied."
    ),
    category="tuning",
    applies_to_firmware=(),
)


async def _run_pvt_show(*, targets, args, plan_only, on_log):
    miner_ip = args.get("miner_ip")
    ns = build_namespace(
        sku=args.get("sku"),
        miner_ip=miner_ip,
        timeout=float(args.get("timeout", 10.0)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_pvt.run_show, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    ok = isinstance(doc, dict) and bool(doc.get("envelope"))
    return make_result(
        ok=ok,
        proof_ladder_state="pvt_observed" if ok else "failed",
        proof_scope="target_observed" if miner_ip and ok else "local_artifact_only",
        summary=f"PVT envelope shown for {args.get('sku')}",
        rows=rows,
        raw_output=captured,
        device_contact="read" if miner_ip else "none",
        targets=[miner_ip] if miner_ip else [],
    )


_PVT_VALIDATE_SPEC = ToolSpec(
    name="pvt-validate",
    title="Validate a freq/volt point against PVT envelope",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("sku", "str", required=True, description="BHB42xxx SKU id"),
        ArgSpec("freq_mhz", "int", required=True, description="Frequency in MHz"),
        ArgSpec("volt_mv", "int", required=True, description="Voltage in mV"),
    ),
    description="Local-only PVT envelope check for a SKU/frequency/voltage tuple.",
    category="tuning",
    applies_to_firmware=(),
)


async def _run_pvt_validate(*, targets, args, plan_only, on_log):
    freq_mhz = args.get("freq_mhz")
    volt_mv = args.get("volt_mv")
    if freq_mhz is None or volt_mv is None:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="pvt-validate requires freq_mhz and volt_mv",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="freq_mhz and volt_mv are required",
        )
    ns = build_namespace(
        sku=args.get("sku"),
        freq_mhz=int(freq_mhz),
        volt_mv=int(volt_mv),
        output_format="json",
    )
    captured = await call_cli_handler(cli_pvt.run_validate, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    passed = bool(doc.get("passed")) if isinstance(doc, dict) else False
    return make_result(
        ok=passed,
        proof_ladder_state="pvt_validated" if passed else "pvt_rejected",
        proof_scope="local_artifact_only",
        summary=(
            f"PVT point accepted for {args.get('sku')}"
            if passed else f"PVT point rejected for {args.get('sku')}"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# Lab backup / SD-card routes
# ---------------------------------------------------------------------------


def _backup_spec(
    name: str,
    title: str,
    args: tuple[ArgSpec, ...],
    *,
    risk: str = "lab",
    description: str,
) -> ToolSpec:
    return ToolSpec(
        name=name,
        title=title,
        risk=risk,  # type: ignore[arg-type]
        requires_target=True,
        supports_bulk=False,
        has_plan_mode=True,
        args=args,
        description=description,
        category="diagnostics",
        applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
    )


_BACKUP_AMLOGIC_BACKUP_SPEC = _backup_spec(
    "backup-amlogic-backup",
    "Amlogic rootfs-window backup (lab)",
    (
        ArgSpec("output_dir", "path", required=True, description="Artifact directory"),
    ),
    risk="lab",
    description=(
        "Lab-only read of the Amlogic rootfs window into an artifact "
        "directory. Required evidence before any guarded write."
    ),
)

_BACKUP_AMLOGIC_READBACK_SPEC = _backup_spec(
    "backup-amlogic-readback",
    "Amlogic rootfs-window readback compare (lab)",
    (
        ArgSpec("image", "path", required=True, description="Candidate image"),
        ArgSpec("output_dir", "path", required=True, description="Artifact directory"),
    ),
    risk="lab",
    description="Lab-only readback comparison for a flashed Amlogic rootfs window.",
)

_BACKUP_AMLOGIC_RESTORE_SPEC = _backup_spec(
    "backup-amlogic-restore",
    "Amlogic restore from saved backup (guarded lab)",
    (
        ArgSpec("artifact_dir", "path", required=True, description="Directory containing backup.uimage"),
        ArgSpec("lab_only", "bool", default=True, description="Required lab acknowledgement"),
        ArgSpec("i_have_recovery", "bool", default=True, description="Required recovery acknowledgement"),
    ),
    risk="lab",
    description="Guarded rollback write of a saved Amlogic backup, followed by readback.",
)

_BACKUP_AMLOGIC_WRITE_SPEC = _backup_spec(
    "backup-amlogic-write",
    "Amlogic persistent lab write (guarded)",
    (
        ArgSpec("image", "path", required=True, description="Candidate image"),
        ArgSpec("artifact_dir", "path", required=True, description="Restore-verified artifact directory"),
        ArgSpec("typed_ack", "str", required=True, description="Type FLASH-AMLOGIC-LAB <ip>"),
    ),
    risk="lab",
    description=(
        "Guarded persistent lab NAND write. Requires restore_verified "
        "artifacts and exact typed acknowledgement."
    ),
)

_BACKUP_BASELINE_SPEC = _backup_spec(
    "backup-baseline",
    "Capture AM2 baseline evidence",
    (
        ArgSpec("artifact_dir", "path", description="Artifact directory"),
    ),
    risk="lab",
    description="Capture AM2 baseline lab evidence for runtime/rollback validation.",
)

_BACKUP_ROLLBACK_SPEC = _backup_spec(
    "backup-rollback",
    "Capture AM2 rollback evidence",
    (
        ArgSpec("artifact_dir", "path", description="Artifact directory"),
    ),
    risk="lab",
    description="Capture AM2 rollback lab evidence after an SD/recovery drill.",
)

_BACKUP_PREPARE_LAB_SPEC = _backup_spec(
    "backup-prepare-lab",
    "Prepare AM2/Amlogic lab evidence",
    (
        ArgSpec("artifact_dir", "path", description="Artifact directory"),
    ),
    risk="lab",
    description=(
        "Capture the minimum lab artifacts and print the next safe "
        "runtime/rollback command. Does not authorize persistent writes."
    ),
)


async def _run_backup_lab(action: str, *, targets, args, plan_only, on_log):
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary=f"backup {action} requires a target",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    target = targets[0]
    if plan_only:
        return make_result(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary=f"Plan: would run backup {action} on {target}",
            rows=[{"ip": target, "backup_action": action, "success": True}],
            raw_output="",
            device_contact="none",
            targets=[target],
        )

    emit_safeguard_warning([target], "lab", on_log)
    ns = build_namespace(
        backup_action=action,
        targets=[target],
        output_dir=args.get("output_dir"),
        image=args.get("image"),
        artifact_dir=args.get("artifact_dir"),
        lab_only=bool(args.get("lab_only", True)),
        i_have_recovery=bool(args.get("i_have_recovery", True)),
        persistent_lab=True,
        yes=True,
        output_format="json" if action == "prepare-lab" else "table",
    )
    handler = cli_backup.run
    if action == "amlogic-write":
        expected = f"FLASH-AMLOGIC-LAB {target}"
        if args.get("typed_ack") != expected:
            return make_result(
                ok=False,
                proof_ladder_state="confirmation_required",
                proof_scope="not_target_contacted",
                summary=f"typed_ack must exactly equal {expected!r}",
                rows=[],
                raw_output="",
                device_contact="none",
                targets=[target],
                error="typed acknowledgement mismatch",
            )
        handler = _handler_with_input(cli_backup.run, expected)

    captured = await call_cli_handler(handler, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    # Prefer the structured success field emitted by prepare-lab and similar
    # JSON-output actions; fall back to positive string matching for the
    # Rich-text actions (amlogic-backup/readback/restore/write/evidence).
    _SUCCESS_SIGNALS = (
        "backup saved to",
        "readback verified",
        "restore verified",
        "write complete and readback verified",
        "evidence captured",
        "lab prep complete",
    )
    if isinstance(doc, dict) and "success" in doc:
        ok = bool(doc["success"])
    else:
        lower = captured.lower()
        ok = any(sig in lower for sig in _SUCCESS_SIGNALS)
    return make_result(
        ok=ok,
        proof_ladder_state="lab_artifact_observed" if ok else "failed",
        proof_scope="target_observed" if ok else "target_unreachable",
        summary=(
            f"backup {action} completed for {target}"
            if ok else f"backup {action} failed for {target}"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="destructive" if action in {"amlogic-restore", "amlogic-write"} else "read",
        targets=[target],
    )


async def _run_backup_amlogic_backup(**kw):
    return await _run_backup_lab("amlogic-backup", **kw)


async def _run_backup_amlogic_readback(**kw):
    return await _run_backup_lab("amlogic-readback", **kw)


async def _run_backup_amlogic_restore(**kw):
    return await _run_backup_lab("amlogic-restore", **kw)


async def _run_backup_amlogic_write(**kw):
    return await _run_backup_lab("amlogic-write", **kw)


async def _run_backup_baseline(**kw):
    return await _run_backup_lab("baseline", **kw)


async def _run_backup_rollback(**kw):
    return await _run_backup_lab("rollback", **kw)


async def _run_backup_prepare_lab(**kw):
    return await _run_backup_lab("prepare-lab", **kw)


_SDCARD_AM2_BUILD_SPEC = ToolSpec(
    name="sdcard-am2-build",
    title="Build AM2 lab SD image",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "board_target",
            "choice",
            default="am2-s19pro",
            choices=("am2-s17p", "am2-s19pro", "am2-s19j"),
            description="Exact AM2 board target",
        ),
        ArgSpec("artifacts", "path", description="S19j Pro boot-artifact directory"),
        ArgSpec("payload_tar", "path", description="S19j Pro DCENT_OS payload tar"),
        ArgSpec("payload_dir", "path", description="S19j Pro extracted payload directory"),
        ArgSpec("device", "str", description="Optional removable SD device"),
        ArgSpec(
            "accept_lab_media",
            "bool",
            default=False,
            description="Acknowledge Experimental AM2 removable-media write",
        ),
        ArgSpec("build_args", "str", description="Legacy typed variant arguments"),
    ),
    description=(
        "Build exact matrix-authorized AM2 boot media and optionally pass it "
        "through the guarded raw-card writer. Never authorizes NAND/eMMC."
    ),
    category="firmware",
    applies_to_firmware=(),
)

_SDCARD_AM2_DRILL_SPEC = ToolSpec(
    name="sdcard-am2-drill",
    title="AM2 SD/recovery drill planner",
    risk="lab",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("artifact_dir", "path", required=True, description="Artifact directory"),
        ArgSpec("runtime_config", "path", description="Optional runtime config path"),
        ArgSpec("build_args", "str", description="Extra args forwarded to builder script"),
    ),
    description=(
        "Guarded AM2 SD/recovery drill: build removable SD media and print "
        "runtime/rollback validation commands. NAND remains untouched."
    ),
    category="firmware",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)

_SDCARD_AM3_BB_VALIDATE_SPEC = ToolSpec(
    name="sdcard-am3-bb-validate",
    title="Validate AM3-BB SD payload tar",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("payload_tar", "path", required=True, description="dcentos-am3-bb-sdcard.tar"),
    ),
    description="Local-only validation of an AM3-BB SD-card payload tar.",
    category="firmware",
    applies_to_firmware=(),
)

_SDCARD_AM3_BB_STAGE_SPEC = ToolSpec(
    name="sdcard-am3-bb-stage",
    title="Stage AM3-BB SD payload files",
    risk="write",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("payload_tar", "path", required=True, description="dcentos-am3-bb-sdcard.tar"),
        ArgSpec("output_dir", "path", required=True, description="Local staging directory"),
    ),
    description=(
        "Safely extract an AM3-BB SD-card payload tar to a local staging "
        "directory. No block-device or miner contact."
    ),
    category="firmware",
    applies_to_firmware=(),
)


# Fail-closed markers: run_am2_build has no JSON path, so a missing/rejected
# builder is reported only as a plain-text error line. These are exact
# substrings of cli.commands.sdcard.run_am2_build's error strings (lowered);
# any of them means the artifact was NOT built -> never claim success.
_SDCARD_AM2_FAILCLOSED_MARKERS = (
    "am2 sd builder not found",              # missing builder script (sdcard.py:1105)
    "refusing build arg",                    # rejected/path-traversal arg (sdcard.py:1111/1090)
    "failed to launch am2 sd builder",       # OSError launching bash (sdcard.py:1118)
    "failed",                                # generic nonzero fallback (unchanged catch-all)
)


async def _run_sdcard_action(action: str, *, targets, args, plan_only, on_log):
    if plan_only:
        return make_result(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary=f"Plan: would run sdcard {action}",
            rows=[{"sdcard_action": action, "success": True}],
            raw_output="",
            device_contact="none",
            targets=list(targets or []),
        )
    build_args_raw = args.get("build_args") or ""
    build_args = build_args_raw.split() if isinstance(build_args_raw, str) else list(build_args_raw)
    ns = build_namespace(
        sdcard_action=action,
        build_args=build_args,
        board_target=args.get("board_target"),
        artifacts=args.get("artifacts"),
        payload_tar=args.get("payload_tar"),
        payload_dir=args.get("payload_dir"),
        bitstream=args.get("bitstream"),
        xil_config=args.get("xil_config"),
        size_mb=args.get("size_mb"),
        device=args.get("device"),
        accept_lab_media=bool(args.get("accept_lab_media")),
        am2_write_yes=bool(args.get("yes")),
        dry_run=False,
        target=(targets[0] if targets else args.get("target")),
        artifact_dir=args.get("artifact_dir"),
        runtime_config=args.get("runtime_config"),
        output_dir=args.get("output_dir"),
        output_format="json",
    )
    handler_map = {
        "am2-build": cli_sdcard.run_am2_build,
        "am2-drill": cli_sdcard.run_am2_drill,
        "am3-bb-validate": cli_sdcard.run_am3_bb_validate,
        "am3-bb-stage": cli_sdcard.run_am3_bb_stage,
    }
    handler = handler_map[action]
    captured = await call_cli_handler(handler, ns, on_log=on_log)
    doc = _first_json_doc(captured)
    rows = _rows_from_json_doc(doc)
    if isinstance(doc, dict) and "success" in doc:
        success = bool(doc.get("success"))
    else:
        lowered = captured.lower()
        success = not any(m in lowered for m in _SDCARD_AM2_FAILCLOSED_MARKERS)
    state = "local_artifact_only" if success else "failed"
    scope = "local_artifact_only" if not targets else "not_target_contacted"
    if rows:
        first = rows[0]
        state = str(first.get("state") or first.get("proof_ladder_state") or state)
        scope = str(first.get("proof_scope") or scope)
    return make_result(
        ok=success,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"sdcard {action} completed"
            if success else f"sdcard {action} failed"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=list(targets or []),
    )


async def _run_sdcard_am2_build(**kw):
    return await _run_sdcard_action("am2-build", **kw)


async def _run_sdcard_am2_drill(**kw):
    return await _run_sdcard_action("am2-drill", **kw)


async def _run_sdcard_am3_bb_validate(**kw):
    return await _run_sdcard_action("am3-bb-validate", **kw)


async def _run_sdcard_am3_bb_stage(**kw):
    return await _run_sdcard_action("am3-bb-stage", **kw)


ENTRIES: list[ToolEntry] = [
    ToolEntry(_STATS_SNAPSHOT_SPEC, _run_stats_snapshot),
    ToolEntry(_ACHIEVEMENTS_SPEC, _run_achievements),
    ToolEntry(_CREATURE_SPEC, _run_creature),
    ToolEntry(_BUILD_FLASH_SPEC, _run_build_flash),
    ToolEntry(_OTA_CHECK_SPEC, _run_ota_check),
    ToolEntry(_CHANGELOG_SPEC, _run_changelog),
    ToolEntry(_IMPORT_PREVIEW_SPEC, _run_import_preview),
    ToolEntry(_IMPORT_APPLY_SPEC, _run_import_apply),
    ToolEntry(_IMPORT_DUMP_SPEC, _run_import_dump),
    ToolEntry(_EXTRACT_BMU_SPEC, _run_extract_bmu),
    ToolEntry(_VERIFY_BMU_SPEC, _run_verify_bmu),
    ToolEntry(_DECRYPT_BMU_S21_SPEC, _run_decrypt_bmu_s21),
    ToolEntry(_PVT_SHOW_SPEC, _run_pvt_show),
    ToolEntry(_PVT_VALIDATE_SPEC, _run_pvt_validate),
    ToolEntry(_BACKUP_AMLOGIC_BACKUP_SPEC, _run_backup_amlogic_backup),
    ToolEntry(_BACKUP_AMLOGIC_READBACK_SPEC, _run_backup_amlogic_readback),
    ToolEntry(_BACKUP_AMLOGIC_RESTORE_SPEC, _run_backup_amlogic_restore),
    ToolEntry(_BACKUP_AMLOGIC_WRITE_SPEC, _run_backup_amlogic_write),
    ToolEntry(_BACKUP_BASELINE_SPEC, _run_backup_baseline),
    ToolEntry(_BACKUP_ROLLBACK_SPEC, _run_backup_rollback),
    ToolEntry(_BACKUP_PREPARE_LAB_SPEC, _run_backup_prepare_lab),
    ToolEntry(_SDCARD_AM2_BUILD_SPEC, _run_sdcard_am2_build),
    ToolEntry(_SDCARD_AM2_DRILL_SPEC, _run_sdcard_am2_drill),
    ToolEntry(_SDCARD_AM3_BB_VALIDATE_SPEC, _run_sdcard_am3_bb_validate),
    ToolEntry(_SDCARD_AM3_BB_STAGE_SPEC, _run_sdcard_am3_bb_stage),
]


__all__ = ["ENTRIES"]
