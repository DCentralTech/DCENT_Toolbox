# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fleet management wrappers: fleet-status, fleet-update, fleet-export,
leaderboard, diff.

These surface ``dcent fleet status / update / export``, ``dcent
leaderboard, and dcent diff through the Tool Bridge. Per the project docs
wave-5b: import the existing CLI handlers, never reimplement command
logic.

Proof-ladder vocabulary mirrors the CLI handlers verbatim for
``fleet-update`` and the ``diff`` handler's own dedicated states for
``diff``).
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    diff as cli_diff,
    fleet as cli_fleet,
    leaderboard as cli_leaderboard,
)

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    make_result,
    parse_envelope_and_rows,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# fleet-status
# ---------------------------------------------------------------------------


_FLEET_STATUS_SPEC = ToolSpec(
    name="fleet-status",
    title="Discover + display fleet status",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "range",
            "cidr",
            required=False,
            default="",
            description="Network range: CIDR, range, or single IP",
        ),
        ArgSpec(
            "sort",
            "choice",
            default="hashrate",
            choices=("hashrate", "temp", "uptime", "ip", "shares", "diff", "name"),
            description="Sort column",
        ),
        ArgSpec(
            "watch",
            "bool",
            default=False,
            description="Auto-refresh every N seconds (live mode; not for JSON/CSV)",
        ),
        ArgSpec(
            "interval",
            "int",
            default=10,
            description="Watch refresh interval (s)",
        ),
        ArgSpec(
            "timeout",
            "float",
            default=2.0,
            description="Per-device timeout (s)",
        ),
        ArgSpec(
            "concurrency",
            "int",
            default=50,
            description="Max concurrent probes",
        ),
        ArgSpec(
            "json",
            "bool",
            default=True,
            description="JSON envelope (default; required for TUI capture)",
        ),
    ),
    description=(
        "Discover BitAxe / DCENT_axe devices on the LAN and summarise "
        "hashrate / temps / shares / uptime. Read-only."
    ),
    applies_to_firmware=(),  # fleet view is heterogeneous (all firmwares)
    category="fleet",
)


async def _run_fleet_status(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    range_spec = args.get("range", "")
    # The CLI's `--watch` mode is interactive (clears the screen). The
    # bridge always runs the non-watch path so JSON capture works; the
    # operator gets a snapshot per call.
    ns = build_namespace(
        range=range_spec,
        sort=args.get("sort", "hashrate"),
        watch=False,  # force snapshot; live mode doesn't fit the bridge
        interval=int(args.get("interval", 10)),
        timeout=float(args.get("timeout", 2.0)),
        concurrency=int(args.get("concurrency", 50)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_fleet.run_status, ns, on_log=on_log)
    envelope, rows = parse_envelope_and_rows(captured)
    # fleet status doesn't surface its own proof_ladder_state; we derive
    # `fleet_observed` from the captured envelope's device_count.
    device_count = envelope.get("device_count", len(rows))
    state = "fleet_observed" if device_count else "fleet_empty"
    scope = "network_observed"
    summary = (
        f"Fleet scan over {range_spec}: {device_count} device(s) observed"
        if device_count
        else f"Fleet scan over {range_spec}: no BitAxe / DCENT_axe devices found"
    )
    return make_result(
        ok=True,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=[range_spec],
    )


# ---------------------------------------------------------------------------
# fleet-update
# ---------------------------------------------------------------------------


_FLEET_UPDATE_SPEC = ToolSpec(
    name="fleet-update",
    title="Parallel OTA firmware update across fleet",
    risk="destructive",
    requires_target=False,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("plan_device", "str", description="Space-separated IP=PCB_REVISION entries for the offline plan"),
        ArgSpec("accept_ds4432u_risk", "str", description="Space-separated exact DS4432U scopes from the per-device plan"),
        ArgSpec(
            "firmware",
            "path",
            required=True,
            description="Firmware .bin to push to every matching device",
        ),
        ArgSpec(
            "range",
            "cidr",
            required=False,
            default="",
            description="Network range to scan first",
        ),
        ArgSpec(
            "max_concurrent",
            "int",
            default=5,
            description="Max parallel OTA flashes",
        ),
        ArgSpec(
            "filter",
            "str",
            description="Regex filter on hostname/model/ip",
        ),
        ArgSpec(
            "timeout",
            "float",
            default=2.0,
            description="Discovery timeout (s)",
        ),
        ArgSpec(
            "ota_timeout",
            "int",
            default=120,
            description="Per-device OTA timeout (s)",
        ),
        ArgSpec(
            "target_version",
            "str",
            description="(Documentation only) expected version after update",
        ),
    ),
    description=(
        "Discover the fleet on a CIDR then push an OTA firmware in "
        "parallel. Plan mode emits dry_run_ready with no upload; execute "
        "requires the same confirmation path as the CLI. Proof ladder: "
        "success means upload_accepted only; "
        "post-OTA reboot, expected version, rollback, and accepted-share "
        "proof require follow-up verification."
    ),
    applies_to_firmware=(),  # fleet view is heterogeneous (all firmwares)
    category="fleet",
)


async def _run_fleet_update(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    range_spec = args.get("range", "")
    firmware = args.get("firmware")
    safeguard_targets = list(targets) or [range_spec]
    emit_safeguard_warning(safeguard_targets, "destructive", on_log)

    ns = build_namespace(
        range=range_spec,
        firmware=firmware,
        plan_device=(args.get("plan_device") or "").split(),
        accept_ds4432u_risk=(args.get("accept_ds4432u_risk") or "").split(),
        max_concurrent=int(args.get("max_concurrent", 5)),
        filter=args.get("filter"),
        timeout=float(args.get("timeout", 2.0)),
        ota_timeout=int(args.get("ota_timeout", 120)),
        yes=bool(args.get("yes", False)),
        dry_run=plan_only,
        output_format="json",
    )
    captured = await call_cli_handler(cli_fleet.run_update, ns, on_log=on_log)
    envelope, rows = parse_envelope_and_rows(captured)

    states = {str(r.get("fleet_update_state", "")) for r in rows}
    if plan_only:
        envelope_state = "dry_run_ready"
        envelope_scope = "not_target_contacted"
        contact = "none"
    elif not rows:
        envelope_state = "failed_before_upload"
        envelope_scope = "not_target_contacted"
        contact = "none"
    elif states == {"ota_upload_accepted"}:
        envelope_state = "upload_accepted"
        envelope_scope = "execution_attempted_only"
        contact = "destructive"
    elif "ota_failed" in states and "ota_upload_accepted" not in states:
        envelope_state = "failed_before_upload"
        envelope_scope = "not_target_contacted"
        contact = "destructive"
    elif "confirmation_required" in states:
        envelope_state = "confirmation_required"
        envelope_scope = "not_target_contacted"
        contact = "none"
    elif "ota_upload_accepted" in states:
        envelope_state = "upload_accepted"
        envelope_scope = "execution_attempted_only"
        contact = "destructive"
    else:
        first = rows[0] if rows else {}
        envelope_state = str(
            first.get("proof_ladder_state")
            or first.get("fleet_update_state")
            or "not_started"
        )
        envelope_scope = str(first.get("proof_scope") or "not_target_contacted")
        contact = "destructive"

    successes = [r.get("success", False) for r in rows]
    ok = bool(successes) and all(bool(s) for s in successes)
    if plan_only:
        ok = bool(rows)

    summary = (
        f"plan: would push {firmware} to {len(rows)} discovered target(s)"
        if plan_only
        else (
            f"fleet OTA: {sum(1 for s in successes if s)}/{len(rows)} accepted; "
            "rollback, expected-version, and mining proof pending"
        )
    )

    return make_result(
        ok=ok,
        proof_ladder_state=envelope_state,
        proof_scope=envelope_scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact=contact,  # type: ignore[arg-type]
        targets=safeguard_targets,
    )


# ---------------------------------------------------------------------------
# fleet-export
# ---------------------------------------------------------------------------


_FLEET_EXPORT_SPEC = ToolSpec(
    name="fleet-export",
    title="Export fleet inventory to CSV / JSON",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec("csv", "path", description="Output CSV path"),
        ArgSpec("json", "path", description="Output JSON path"),
        ArgSpec(
            "range",
            "cidr",
            default="",
            description="Network range",
        ),
        ArgSpec(
            "timeout",
            "float",
            default=2.0,
            description="Per-device timeout (s)",
        ),
        ArgSpec(
            "concurrency",
            "int",
            default=50,
            description="Max concurrent probes",
        ),
    ),
    description=(
        "Discover the fleet and write an inventory snapshot to disk "
        "(CSV / JSON). Read-only; writes to local files, not miners."
    ),
    applies_to_firmware=(),  # fleet view is heterogeneous (all firmwares)
    category="fleet",
)


async def _run_fleet_export(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    range_spec = args.get("range", "")
    ns = build_namespace(
        range=range_spec,
        export_csv=args.get("csv"),
        export_json=args.get("json"),
        timeout=float(args.get("timeout", 2.0)),
        concurrency=int(args.get("concurrency", 50)),
        output_format="table",
    )
    captured = await call_cli_handler(cli_fleet.run_export, ns, on_log=on_log)
    state = "exported"
    scope = "local_artifact_only"
    summary = (
        f"Fleet exported from {range_spec}; outputs: "
        f"csv={args.get('csv') or '-'} json={args.get('json') or '-'}"
    )
    return make_result(
        ok=True,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=[],
        raw_output=captured,
        device_contact="read",
        targets=[range_spec],
    )


# ---------------------------------------------------------------------------
# leaderboard
# ---------------------------------------------------------------------------


_LEADERBOARD_SPEC = ToolSpec(
    name="leaderboard",
    title="Fleet leaderboard rankings",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "range",
            "cidr",
            default="",
            description="Network range",
        ),
        ArgSpec(
            "category",
            "choice",
            default="",
            choices=(
                "",
                "hashrate",
                "diff",
                "streak",
                "shares",
                "efficiency",
                "uptime",
            ),
            description="Single category (blank = all)",
        ),
        ArgSpec(
            "limit",
            "int",
            default=10,
            description="Top-N rows (display only; not enforced by CLI)",
        ),
        ArgSpec(
            "timeout",
            "float",
            default=2.0,
            description="Per-device timeout (s)",
        ),
        ArgSpec(
            "concurrency",
            "int",
            default=50,
            description="Max concurrent probes",
        ),
    ),
    description=(
        "Rank fleet devices by hashrate / efficiency / streak / shares / "
        "diff / uptime. Read-only."
    ),
    applies_to_firmware=(),  # fleet view is heterogeneous (all firmwares)
    category="fleet",
)


async def _run_leaderboard(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    range_spec = args.get("range", "")
    category = args.get("category") or None
    ns = build_namespace(
        range=range_spec,
        category=category,
        timeout=float(args.get("timeout", 2.0)),
        concurrency=int(args.get("concurrency", 50)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_leaderboard.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state = "leaderboard_observed" if captured.strip() else "fleet_empty"
    return make_result(
        ok=True,
        proof_ladder_state=state,
        proof_scope="network_observed",
        summary=(
            f"Leaderboard built over {range_spec}"
            + (f", category={category}" if category else "")
        ),
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=[range_spec],
    )


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


_DIFF_SPEC = ToolSpec(
    name="diff",
    title="Compare running firmware vs latest available",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "latest",
            "str",
            description="Manually specify latest version (e.g. v0.3.0)",
        ),
        ArgSpec(
            "firmware_dir",
            "path",
            description="Scan directory for .bin firmware files",
        ),
        ArgSpec(
            "changelog_path",
            "path",
            description="Path to CHANGELOG.md for diff details",
        ),
    ),
    description=(
        "Compare a device's running firmware version against the latest "
        "available (manual / manifest / GitHub). Reports both "
        "diff_state (up_to_date / update_available / ahead / unreachable / "
        "comparison_unavailable) and a separate latest_proof_scope."
    ),
    applies_to_firmware=("bitaxe",),  # scan_firmware_dir only globs DCENT_axe-vX.Y.Z .bin files
    category="recon",
)


async def _run_diff(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="diff requires at least one target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )

    rows: list[dict[str, Any]] = []
    raw_chunks: list[str] = []
    for ip in targets:
        ns = build_namespace(
            ip=ip,
            latest=args.get("latest"),
            firmware_dir=args.get("firmware_dir"),
            changelog_path=args.get("changelog_path"),
            dry_run=plan_only,
            output_format="json",
        )
        captured = await call_cli_handler(cli_diff.run, ns, on_log=on_log)
        raw_chunks.append(captured)
        envelope, _ = parse_envelope_and_rows(captured)
        result_row = envelope.get("result") if isinstance(envelope, dict) else None
        if isinstance(result_row, dict):
            rows.append(result_row)

    if rows:
        state, scope, ok = derive_states(
            rows,
            fallback_state="dry_run_ready" if plan_only else "unknown",
            fallback_scope="not_target_contacted" if plan_only else "target_observed",
        )
    else:
        state = "dry_run_ready" if plan_only else "unreachable"
        scope = "not_target_contacted" if plan_only else "target_unreachable"
        ok = False

    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would compare running vs latest" if plan_only
            else f"Diff completed across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output="\n".join(raw_chunks),
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# fleet-convert (wave-17 fleet-gui lane: batch DCENT_OS conversion via
# dcent-migrate — the wave-16 census #1 install-parity gap, weight 147)
# ---------------------------------------------------------------------------


_FLEET_CONVERT_SPEC = ToolSpec(
    name="fleet-convert",
    title="Batch fleet conversion to DCENT_OS (dcent-migrate)",
    risk="destructive",
    requires_target=False,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "plan",
            "str",
            required=True,
            description=(
                "Targets: comma-separated IPs or CSV file "
                "(ip[,ssh_port][,http_port][,firmware_class][,board][,label])"
            ),
        ),
        ArgSpec(
            "artifact",
            "path",
            description=(
                "Install capsule tar.gz (dcent-migrate shape: install.sh + "
                "READBACK.tsv + .sha256 sidecar). Required for execute; "
                "plan mode never touches devices."
            ),
        ),
        ArgSpec(
            "records",
            "path",
            description="Scan records file (dcent-migrate --scan --records) for probe-free classification",
        ),
        ArgSpec(
            "max_parallel",
            "int",
            default=3,
            description="Max simultaneous device conversions",
        ),
        ArgSpec(
            "identity",
            "path",
            description="SSH identity file passed through to dcent-migrate",
        ),
        ArgSpec(
            "ssh_user",
            "str",
            default="root",
            description="Device ssh user (default root)",
        ),
        ArgSpec(
            "timeout",
            "int",
            default=600,
            description="Per-device convert timeout (s)",
        ),
        ArgSpec(
            "output_dir",
            "path",
            description="Batch report directory (default fleet-convert-reports/<id>)",
        ),
    ),
    description=(
        "Convert a batch of miners to DCENT_OS by driving the proven "
        "dcent-migrate converter per device. One device's failure NEVER "
        "aborts another (isolation law); failures are quarantined in the "
        "batch report. Plan mode = the per-device plan matrix with zero "
        "device contact. Execute runs the full guarded journey per device "
        "(sidecar verify, /tmp staging, install.sh, readback verify). "
        "Proof ladder: success = readback_verified only; boot/mining/"
        "persistence proof stays per-board install-matrix truth."
    ),
    applies_to_firmware=(),  # fleet view is heterogeneous (all firmwares)
    category="fleet",
)


async def _run_fleet_convert(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    plan_spec = args.get("plan") or (",".join(targets) if targets else "")
    safeguard_targets = list(targets) or [str(plan_spec)]
    emit_safeguard_warning(safeguard_targets, "destructive", on_log)

    ns = build_namespace(
        plan_targets=str(plan_spec),
        dry_run=bool(plan_only),
        records=args.get("records"),
        artifact=args.get("artifact"),
        identity=args.get("identity"),
        ssh_user=str(args.get("ssh_user", "root") or "root"),
        max_parallel=int(args.get("max_parallel", 3) or 3),
        timeout=int(args.get("timeout", 600) or 600),
        output_dir=args.get("output_dir"),
        continue_on_error=True,  # the isolation default; explicit here
        yes=True,  # the TUI ProofLadderConfirm IS the confirmation gate
        output_format="json",
    )
    captured = await call_cli_handler(cli_fleet.run_convert, ns, on_log=on_log)
    envelope, rows = parse_envelope_and_rows(captured)

    if plan_only:
        n_planned = sum(1 for r in rows if r.get("verdict") == "dry_run_planned")
        n_refused = sum(1 for r in rows if r.get("verdict") == "dry_run_refused")
        return make_result(
            ok=bool(rows),
            proof_ladder_state="batch_plan_ready",
            proof_scope="not_target_contacted",
            summary=(
                f"Batch plan: {n_planned} device(s) would convert, "
                f"{n_refused} refused at plan time; zero device contact"
            ),
            rows=rows,
            raw_output=captured,
            device_contact="none",
            targets=safeguard_targets,
        )

    summary_env = envelope.get("summary", {}) if isinstance(envelope, dict) else {}
    converted = int(summary_env.get("converted", 0))
    quarantined = int(summary_env.get("quarantined", 0))
    total = int(summary_env.get("total", len(rows)))
    aborted = bool(summary_env.get("aborted", False))
    if total and converted == total:
        state, ok = "batch_converted_readback_verified", True
    elif aborted:
        state, ok = "batch_aborted_inflight_finished", False
    elif converted > 0:
        state, ok = "batch_partial_quarantined", False
    else:
        state, ok = "batch_all_failed_quarantined", False
    summary = (
        f"Batch convert: {converted}/{total} converted (readback-verified), "
        f"{quarantined} quarantined; isolation held — no failure aborted another device"
        + ("; batch ABORTED by operator signal" if aborted else "")
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope="execution_attempted_only",
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="destructive",
        targets=safeguard_targets,
    )


# ---------------------------------------------------------------------------
# fleet-rollback (wave-18 FLEET-ROLLBACK lane: batch rollback through the
# dcent-rollback revert rail — the fleet surface's install/uninstall symmetry)
# ---------------------------------------------------------------------------


_FLEET_ROLLBACK_SPEC = ToolSpec(
    name="fleet-rollback",
    title="Batch fleet rollback (dcent-rollback revert rail)",
    risk="destructive",
    requires_target=False,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "plan",
            "str",
            required=True,
            description=(
                "Targets: comma-separated IPs or CSV file "
                "(ip[,ssh_port][,http_port][,firmware_class][,board][,label]) "
                "— same grammar as fleet-convert"
            ),
        ),
        ArgSpec(
            "states",
            "path",
            description=(
                "Saved 'dcent-rollback --targets <ip>' documents (directory "
                "of <ip>.json or one JSON {ip: document} file). Required "
                "for plan mode: the zero-contact eligibility source."
            ),
        ),
        ArgSpec(
            "kind",
            "str",
            default="",
            description=(
                "Pin the rollback kind (zynq_slot_flip | "
                "am2_native_env_replay); default = best eligible per device"
            ),
        ),
        ArgSpec(
            "max_parallel",
            "int",
            default=3,
            description="Max simultaneous device rollbacks",
        ),
        ArgSpec(
            "identity",
            "path",
            description="SSH identity file passed through to dcent-rollback",
        ),
        ArgSpec(
            "ssh_user",
            "str",
            default="root",
            description="Device ssh user (default root)",
        ),
        ArgSpec(
            "timeout",
            "int",
            default=600,
            description="Per-device rollback timeout (s)",
        ),
        ArgSpec(
            "output_dir",
            "path",
            description="Batch report directory (default fleet-rollback-reports/<id>)",
        ),
    ),
    description=(
        "Roll a batch of miners back to their previous firmware by driving "
        "the proven dcent-rollback rail per device. One device's failure "
        "NEVER aborts another (isolation law); failures are quarantined in "
        "the batch report. Plan mode = the per-device eligibility matrix "
        "from saved probe documents with ZERO device contact. Execute "
        "submits each device through the rail's own gates (read-only "
        "probe, fresh plan, device-side executor re-verification, "
        "fw_setenv-only mutation). Proof ladder: success = the executor's "
        "own committed classification only; not-eligible classes are "
        "reported honestly, never promised a one-click rollback."
    ),
    applies_to_firmware=(),  # fleet view is heterogeneous (all firmwares)
    category="fleet",
)


async def _run_fleet_rollback(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    plan_spec = args.get("plan") or (",".join(targets) if targets else "")
    safeguard_targets = list(targets) or [str(plan_spec)]
    emit_safeguard_warning(safeguard_targets, "destructive", on_log)

    ns = build_namespace(
        plan_targets=str(plan_spec),
        dry_run=bool(plan_only),
        states=args.get("states"),
        kind=args.get("kind") or None,
        identity=args.get("identity"),
        ssh_user=str(args.get("ssh_user", "root") or "root"),
        max_parallel=int(args.get("max_parallel", 3) or 3),
        timeout=int(args.get("timeout", 600) or 600),
        output_dir=args.get("output_dir"),
        continue_on_error=True,  # the isolation default; explicit here
        yes=True,  # the TUI ProofLadderConfirm IS the confirmation gate
        output_format="json",
    )
    captured = await call_cli_handler(cli_fleet.run_rollback, ns, on_log=on_log)
    envelope, rows = parse_envelope_and_rows(captured)

    if plan_only:
        n_planned = sum(1 for r in rows if r.get("verdict") == "dry_run_planned")
        n_refused = sum(1 for r in rows if r.get("verdict") == "dry_run_refused")
        return make_result(
            ok=bool(rows),
            proof_ladder_state="batch_plan_ready",
            proof_scope="not_target_contacted",
            summary=(
                f"Batch plan: {n_planned} device(s) would roll back, "
                f"{n_refused} refused at plan time; zero device contact"
            ),
            rows=rows,
            raw_output=captured,
            device_contact="none",
            targets=safeguard_targets,
        )

    summary_env = envelope.get("summary", {}) if isinstance(envelope, dict) else {}
    rolled = int(summary_env.get("rolled_back", 0))
    quarantined = int(summary_env.get("quarantined", 0))
    total = int(summary_env.get("total", len(rows)))
    aborted = bool(summary_env.get("aborted", False))
    if total and rolled == total:
        state, ok = "batch_rolled_back_executor_committed", True
    elif aborted:
        state, ok = "batch_aborted_inflight_finished", False
    elif rolled > 0:
        state, ok = "batch_partial_quarantined", False
    else:
        state, ok = "batch_all_failed_quarantined", False
    summary = (
        f"Batch rollback: {rolled}/{total} rolled back (executor-committed), "
        f"{quarantined} quarantined; isolation held — no failure aborted "
        "another device; never-destructive: refusing devices were not mutated"
        + ("; batch ABORTED by operator signal" if aborted else "")
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope="execution_attempted_only",
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="destructive",
        targets=safeguard_targets,
    )


# ---------------------------------------------------------------------------
# Registry export
# ---------------------------------------------------------------------------


_FLEET_RAIL_SPEC = ToolSpec(
    name="fleet-rail", title="Review mining power consent", category="fleet", risk="destructive",
    requires_target=True, supports_bulk=False, has_plan_mode=True,
    args=(ArgSpec("accept_crash_cut_gap", "str", description="--accept-crash-cut-gap scope from the running image"),
          ArgSpec("revoke_crash_cut_gap", "str", description="--revoke-crash-cut-gap scope from the running image"),
          ArgSpec("accept_ds4432u_risk", "str", description="--accept-ds4432u-risk exact scope from plan"),
          ArgSpec("revoke_ds4432u_risk", "str", description="--revoke-ds4432u-risk exact scope from plan"),
          ArgSpec("pcb_revision", "str", description="Revision printed on the selected PCB"),
          ArgSpec("password", "secret", description="Owner password for this device")),
    description="Read the voltage and cutoff warning and confirm the PCB revision for this running image.",
    applies_to_firmware=(),
)


async def _run_fleet_rail(*, targets, args, plan_only, on_log):
    rows = []
    if len(targets) == 1:
        rows.append(await cli_fleet.device_rail_decision(
            targets[0], [args.get("accept_ds4432u_risk")], [args.get("revoke_ds4432u_risk")],
            plan_only=plan_only, confirmed_revision=args.get("pcb_revision"),
            owner_password=lambda _: args.get("password") or "",
            show=on_log or (lambda message: None), crash_accepted=[args.get("accept_crash_cut_gap")],
            crash_revoked=[args.get("revoke_crash_cut_gap")]))
    submitted = any(row["submitted"] for row in rows)
    return make_result(ok=submitted or (plan_only and bool(rows) and bool(rows[0]["scope"])),
        proof_ladder_state="decision_saved" if submitted else "review",
        proof_scope="running_device", summary=rows[0]["detail"] if rows else "Select one device.",
        rows=rows, raw_output="", device_contact="write" if submitted else "read", targets=targets)


ENTRIES: list[ToolEntry] = [
    ToolEntry(_FLEET_STATUS_SPEC, _run_fleet_status),
    ToolEntry(_FLEET_UPDATE_SPEC, _run_fleet_update),
    ToolEntry(_FLEET_CONVERT_SPEC, _run_fleet_convert),
    ToolEntry(_FLEET_ROLLBACK_SPEC, _run_fleet_rollback),
    ToolEntry(_FLEET_EXPORT_SPEC, _run_fleet_export),
    ToolEntry(_FLEET_RAIL_SPEC, _run_fleet_rail),
    ToolEntry(_LEADERBOARD_SPEC, _run_leaderboard),
    ToolEntry(_DIFF_SPEC, _run_diff),
]


__all__ = [
    "ENTRIES",
    "_FLEET_STATUS_SPEC",
    "_FLEET_UPDATE_SPEC",
    "_FLEET_CONVERT_SPEC",
    "_FLEET_ROLLBACK_SPEC",
    "_FLEET_EXPORT_SPEC",
    "_LEADERBOARD_SPEC",
    "_DIFF_SPEC",
]
