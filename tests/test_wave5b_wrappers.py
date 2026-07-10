"""Wave-5b wrapper tests.

Covers the 14 new ToolSpec entries added in
:mod:`dcent_toolbox.tui.tools.wave5b_registry`. Pattern mirrors the
existing :file:`test_tool_bridge_wrappers.py`: patch the CLI handler,
assert the bridge produces the right ToolResult shape, device_contact,
proof_ladder_state, and on_log emission.

Destructive entries (``fleet-update``, ``ota-update``) get
plan-only-state + lab unit safeguard tests. Local-only entries
(``support``, ``diff`` plan, ``monitor``, ``nvs-*``) get
no-network-required tests.

Tests do not hit the network. The CLI handlers are patched to print
JSON envelopes shaped like the real handlers.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from dcent_toolbox.tui.tools import ToolResult, list_tools, run_tool


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _patch_handler(
    monkeypatch: pytest.MonkeyPatch,
    module_path: str,
    func_name: str,
    *,
    output: str | None = None,
    payload: dict | list | None = None,
    raise_exc: BaseException | None = None,
    capture_ns: bool = True,
) -> dict[str, Any]:
    """Install a stub for ``<module_path>.<func_name>``.

    The stub prints ``output`` (raw string) or ``json.dumps(payload)``
    to stdout and records the Namespace it was called with.
    """
    state: dict[str, Any] = {"calls": 0, "namespace": None}

    def _fake(ns):
        state["calls"] += 1
        if capture_ns:
            state["namespace"] = ns
        if raise_exc is not None:
            raise raise_exc
        if output is not None:
            print(output)
        elif payload is not None:
            print(json.dumps(payload))

    module = __import__(module_path, fromlist=[func_name])
    monkeypatch.setattr(module, func_name, _fake)
    return state


# ---------------------------------------------------------------------------
# Registry presence
# ---------------------------------------------------------------------------


WAVE5B_NAMES = {
    "fleet-status",
    "fleet-update",
    "fleet-export",
    "leaderboard",
    "diff",
    "autotune",
    "ota-update",
    "nvs-dump",
    "nvs-read",
    "stats-live",
    "diag-bundle",
    "monitor",
    "support",
    "boot-phase",
}


def test_wave5b_entries_registered() -> None:
    names = {t.name for t in list_tools()}
    missing = WAVE5B_NAMES - names
    assert not missing, f"wave-5b missing entries: {missing}"


def test_wave5b_entry_count() -> None:
    assert len(WAVE5B_NAMES) == 14


# ---------------------------------------------------------------------------
# fleet-status
# ---------------------------------------------------------------------------


def test_fleet_status_yields_envelope(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.fleet",
        "run_status",
        payload={"device_count": 2, "devices": [{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}]},
    )
    log: list[str] = []
    result = asyncio.run(
        run_tool(
            "fleet-status",
            [],
            {"range": "10.0.0.0/24"},
            on_log=log.append,
        )
    )
    assert isinstance(result, ToolResult)
    assert result.ok
    assert result.proof_ladder_state == "fleet_observed"
    assert result.proof_scope == "network_observed"
    assert result.device_contact == "read"
    assert log


def test_fleet_status_empty_fleet(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.fleet",
        "run_status",
        payload={"device_count": 0, "devices": []},
    )
    result = asyncio.run(
        run_tool("fleet-status", [], {"range": "10.0.0.0/24"})
    )
    assert result.proof_ladder_state == "fleet_empty"


# ---------------------------------------------------------------------------
# fleet-update
# ---------------------------------------------------------------------------


def test_fleet_update_plan_only_no_destructive_call(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.fleet",
        "run_update",
        payload={
            "results": [
                {
                    "ip": "10.0.0.1",
                    "fleet_update_state": "dry_run_ready",
                    "proof_ladder_state": "dry_run_ready",
                    "proof_scope": "not_target_contacted",
                    "success": True,
                },
            ],
        },
    )
    result = asyncio.run(
        run_tool(
            "fleet-update",
            [],
            {"firmware": "/tmp/fw.bin", "range": "10.0.0.0/24"},
            plan_only=True,
        )
    )
    assert state["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_fleet_update_per_target_failure_does_not_crash(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.fleet",
        "run_update",
        payload={
            "results": [
                {
                    "ip": "10.0.0.1",
                    "fleet_update_state": "ota_upload_accepted",
                    "proof_ladder_state": "ota_upload_accepted",
                    "proof_scope": "ota_upload_accepted",
                    "success": True,
                },
                {
                    "ip": "10.0.0.2",
                    "fleet_update_state": "ota_failed",
                    "proof_ladder_state": "ota_failed",
                    "proof_scope": "ota_upload_failed",
                    "success": False,
                    "detail": "upload failed",
                },
            ],
        },
    )
    result = asyncio.run(
        run_tool(
            "fleet-update",
            [],
            {"firmware": "/tmp/fw.bin", "range": "10.0.0.0/24", "yes": True},
        )
    )
    assert result.proof_ladder_state == "upload_accepted"
    assert any(not r.get("success", True) for r in result.rows)
    assert result.ok is False


def test_fleet_update_78_safeguard(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.fleet",
        "run_update",
        payload={"results": [{
            "ip": "192.168.1.78",
            "fleet_update_state": "ota_upload_accepted",
            "success": True,
        }]},
    )
    log: list[str] = []
    asyncio.run(
        run_tool(
            "fleet-update",
            ["192.168.1.78"],
            {"firmware": "/tmp/fw.bin", "yes": True},
            on_log=log.append,
        )
    )
    safeguards = [line for line in log if "[safeguard]" in line]
    assert safeguards
    assert "192.168.1.78" in safeguards[0]


# ---------------------------------------------------------------------------
# fleet-export
# ---------------------------------------------------------------------------


def test_fleet_export_is_local_write(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.fleet",
        "run_export",
        output="Exported 2 devices to /tmp/out.csv",
    )
    result = asyncio.run(
        run_tool("fleet-export", [], {"csv": "/tmp/out.csv", "range": "10.0.0.0/24"})
    )
    assert result.proof_ladder_state == "exported"
    assert result.proof_scope == "local_artifact_only"
    assert result.device_contact == "read"


# ---------------------------------------------------------------------------
# leaderboard
# ---------------------------------------------------------------------------


def test_leaderboard_runs_against_range(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.leaderboard",
        "run",
        payload={"hashrate": [{"rank": 1, "ip": "10.0.0.1", "value": "4 TH/s"}]},
    )
    result = asyncio.run(
        run_tool("leaderboard", [], {"range": "10.0.0.0/24"})
    )
    assert result.proof_ladder_state == "leaderboard_observed"
    assert result.device_contact == "read"


# ---------------------------------------------------------------------------
# diff
# ---------------------------------------------------------------------------


def test_diff_local_only_plan(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.diff",
        "run",
        payload={
            "result": {
                "ip": "10.0.0.1",
                "success": True,
                "diff_state": "dry_run_ready",
                "proof_ladder_state": "dry_run_ready",
                "proof_scope": "not_target_contacted",
            },
        },
    )
    result = asyncio.run(
        run_tool("diff", ["10.0.0.1"], {}, plan_only=True)
    )
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_diff_reports_update_available(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.diff",
        "run",
        payload={
            "result": {
                "ip": "10.0.0.1",
                "success": True,
                "diff_state": "update_available",
                "proof_ladder_state": "update_available",
                "proof_scope": "target_observed",
                "running": "v0.2.0",
                "latest": "v0.3.0",
            },
        },
    )
    result = asyncio.run(run_tool("diff", ["10.0.0.1"], {}))
    assert result.proof_ladder_state == "update_available"
    assert result.proof_scope == "target_observed"
    assert result.device_contact == "read"


def test_diff_requires_target() -> None:
    result = asyncio.run(run_tool("diff", [], {}))
    assert result.ok is False
    assert result.error == "no targets"


# ---------------------------------------------------------------------------
# autotune
# ---------------------------------------------------------------------------


def test_autotune_passes_no_watch_and_propagates_yes(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.autotune",
        "run",
        output="autotune complete",
    )
    result = asyncio.run(
        run_tool(
            "autotune",
            ["10.0.0.1"],
            {"mode": "efficiency", "duration": 10, "target_temp": 60},
        )
    )
    ns = state["namespace"]
    assert ns.no_watch is True  # critical: bridge MUST disable Rich Live UI
    # The bridge propagates the caller's `yes` (default False) like every other
    # wrapper; it does NOT force the write gate open. The TUI ProofLadderConfirm
    # injects yes=True into args after the operator confirms.
    assert ns.yes is False
    assert ns.target == "10.0.0.1"
    assert result.device_contact == "write"


def test_autotune_dry_run_propagates(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.autotune",
        "run",
        output="dry run",
    )
    result = asyncio.run(
        run_tool("autotune", ["10.0.0.1"], {}, plan_only=True)
    )
    assert state["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# ota-update (HTTP REST OTA)
# ---------------------------------------------------------------------------


def test_ota_update_dry_run_no_destructive_call(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.ota",
        "run_update",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "ota_state": "dry_run_ready",
                "proof_ladder_state": "dry_run_ready",
                "proof_scope": "future_upload_accepted_only",
                "success": True,
            }],
        },
    )
    result = asyncio.run(
        run_tool(
            "ota-update",
            ["10.0.0.1"],
            {"firmware": "/tmp/fw.bin"},
            plan_only=True,
        )
    )
    assert state["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_ota_update_expected_version_observed(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.ota",
        "run_update",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "ota_state": "expected_version_observed",
                "proof_ladder_state": "expected_version_observed",
                "proof_scope": "expected_version_board_model_only",
                "success": True,
            }],
        },
    )
    result = asyncio.run(
        run_tool(
            "ota-update",
            ["10.0.0.1"],
            {"firmware": "/tmp/fw.bin", "yes": True, "target_version": "v0.3.0"},
        )
    )
    assert result.proof_ladder_state == "expected_version_observed"
    assert result.proof_scope == "expected_version_board_model_only"
    assert result.device_contact == "destructive"


def test_ota_update_device_online_after_upload(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.ota",
        "run_update",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "ota_state": "device_online_after_upload",
                "proof_ladder_state": "device_online_after_upload",
                "proof_scope": "online_after_upload_only",
                "success": True,
            }],
        },
    )
    result = asyncio.run(
        run_tool(
            "ota-update",
            ["10.0.0.1"],
            {"firmware": "/tmp/fw.bin", "yes": True},
        )
    )
    assert result.proof_ladder_state == "device_online_after_upload"


def test_ota_update_unknown_after_upload(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.ota",
        "run_update",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "ota_state": "unknown_after_upload",
                "proof_ladder_state": "unknown_after_upload",
                "proof_scope": "unknown_after_upload",
                "success": False,
            }],
        },
    )
    result = asyncio.run(
        run_tool(
            "ota-update",
            ["10.0.0.1"],
            {"firmware": "/tmp/fw.bin", "yes": True},
        )
    )
    assert result.proof_ladder_state == "unknown_after_upload"


def test_ota_update_78_safeguard(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.ota",
        "run_update",
        payload={"results": [{
            "ip": "192.168.1.78",
            "ota_state": "verification_pending",
            "success": True,
        }]},
    )
    log: list[str] = []
    asyncio.run(
        run_tool(
            "ota-update",
            ["192.168.1.78"],
            {"firmware": "/tmp/fw.bin", "yes": True},
            on_log=log.append,
        )
    )
    safeguards = [line for line in log if "[safeguard]" in line]
    assert safeguards
    assert "192.168.1.78" in safeguards[0]


# ---------------------------------------------------------------------------
# nvs-dump / nvs-read
# ---------------------------------------------------------------------------


def test_nvs_dump_local_only_no_network(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.nvs",
        "run_dump",
        payload={
            "result": {
                "port": "COM3",
                "success": True,
                "nvs_dump_state": "entries_decoded",
                "proof_ladder_state": "entries_decoded",
                "proof_scope": "target_observed",
                "entries_count": 4,
            },
        },
    )
    result = asyncio.run(
        run_tool("nvs-dump", [], {"serial_port": "COM3"})
    )
    assert state["namespace"].port == "COM3"
    assert result.proof_ladder_state == "entries_decoded"
    assert result.device_contact == "read"


def test_nvs_dump_requires_serial_port() -> None:
    result = asyncio.run(run_tool("nvs-dump", [], {}))
    assert result.ok is False
    assert "serial_port" in (result.error or "")


def test_nvs_read_key_found(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.nvs",
        "run_read",
        payload={
            "result": {
                "port": "COM3",
                "success": True,
                "nvs_read_state": "key_found",
                "proof_ladder_state": "key_found",
                "proof_scope": "target_observed",
                "key": "wifi_ssid",
                "matches_count": 1,
            },
        },
    )
    result = asyncio.run(
        run_tool("nvs-read", [], {"serial_port": "COM3", "key": "wifi_ssid"})
    )
    assert state["namespace"].key == "wifi_ssid"
    assert result.proof_ladder_state == "key_found"


def test_nvs_read_dry_run(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.nvs",
        "run_read",
        payload={
            "result": {
                "port": "COM3",
                "success": True,
                "nvs_read_state": "dry_run_ready",
                "proof_ladder_state": "dry_run_ready",
                "proof_scope": "not_target_contacted",
            },
        },
    )
    result = asyncio.run(
        run_tool(
            "nvs-read",
            [],
            {"serial_port": "COM3", "key": "foo"},
            plan_only=True,
        )
    )
    assert state["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# stats-live (driven directly, not via CLI handler)
# ---------------------------------------------------------------------------


def test_stats_live_collects_ticks(monkeypatch) -> None:
    fake_payload = {
        "hashRate": 4500.0,
        "temp": 55.5,
        "power": 18.2,
        "sharesAccepted": 100,
        "sharesRejected": 2,
        "uptimeSeconds": 3600,
    }

    async def fake_fetch(ip: str):
        return fake_payload

    monkeypatch.setattr(
        "dcent_toolbox.tui.tools.wrappers.bitaxe._stats_one_shot",
        fake_fetch,
    )

    log: list[str] = []
    result = asyncio.run(
        run_tool(
            "stats-live",
            ["10.0.0.1"],
            {"interval": 0.0, "iterations": 3},
            on_log=log.append,
        )
    )
    assert result.ok
    assert result.proof_ladder_state == "stats_observed"
    assert len(result.rows) == 3
    assert log


def test_stats_live_target_unreachable(monkeypatch) -> None:
    async def fake_fetch(ip: str):
        return None

    monkeypatch.setattr(
        "dcent_toolbox.tui.tools.wrappers.bitaxe._stats_one_shot",
        fake_fetch,
    )

    result = asyncio.run(
        run_tool(
            "stats-live",
            ["10.0.0.1"],
            {"interval": 0.0, "iterations": 2},
        )
    )
    assert result.proof_ladder_state == "target_unreachable"


def test_stats_live_requires_target() -> None:
    result = asyncio.run(run_tool("stats-live", [], {}))
    assert result.ok is False
    assert result.error == "no targets"


# ---------------------------------------------------------------------------
# diag-bundle
# ---------------------------------------------------------------------------


def test_diag_bundle_dry_run(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.diag",
        "run_bundle",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "diag_state": "dry_run_ready",
                "proof_scope": "not_target_contacted",
                "redacted": True,
            }],
        },
    )
    result = asyncio.run(
        run_tool("diag-bundle", ["10.0.0.1"], {}, plan_only=True)
    )
    assert state["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_diag_bundle_written_redacted(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.diag",
        "run_bundle",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "diag_state": "bundle_written",
                "proof_scope": "local_artifact_redacted",
                "redacted": True,
                "bundle_path": "/tmp/x.tar.gz",
            }],
        },
    )
    result = asyncio.run(run_tool("diag-bundle", ["10.0.0.1"], {}))
    assert result.proof_ladder_state == "bundle_written"
    assert result.proof_scope == "local_artifact_redacted"


def test_diag_bundle_no_redact_lab_only(monkeypatch) -> None:
    state = _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.diag",
        "run_bundle",
        payload={
            "results": [{
                "ip": "10.0.0.1",
                "diag_state": "bundle_written",
                "proof_scope": "local_artifact_unredacted_lab_only",
                "redacted": False,
            }],
        },
    )
    asyncio.run(
        run_tool("diag-bundle", ["10.0.0.1"], {"no_redact": True})
    )
    assert state["namespace"].redact is False


# ---------------------------------------------------------------------------
# monitor
# ---------------------------------------------------------------------------


def test_monitor_local_only_no_network(monkeypatch) -> None:
    async def fake_read(port, baud, duration, max_lines, on_log):
        out = ["INFO: boot", "WARN: chain", "ERROR: nope"]
        if on_log is not None:
            for line in out:
                on_log(line)
        return out, None

    monkeypatch.setattr(
        "dcent_toolbox.tui.tools.wrappers.diagnostics_extras._monitor_read_async",
        fake_read,
    )
    log: list[str] = []
    result = asyncio.run(
        run_tool(
            "monitor",
            [],
            {"serial_port": "COM3", "duration_seconds": 0.1, "max_lines": 10},
            on_log=log.append,
        )
    )
    assert result.ok
    assert result.proof_ladder_state == "serial_observed"
    assert len(result.rows) == 3
    assert log == ["INFO: boot", "WARN: chain", "ERROR: nope"]


def test_monitor_requires_serial_port() -> None:
    result = asyncio.run(run_tool("monitor", [], {}))
    assert result.ok is False
    assert "serial_port" in (result.error or "")


def test_monitor_handles_open_failure(monkeypatch) -> None:
    async def fake_read(port, baud, duration, max_lines, on_log):
        return [], "failed to open COM3: simulated"

    monkeypatch.setattr(
        "dcent_toolbox.tui.tools.wrappers.diagnostics_extras._monitor_read_async",
        fake_read,
    )
    result = asyncio.run(
        run_tool(
            "monitor",
            [],
            {"serial_port": "COM3", "duration_seconds": 0.0},
        )
    )
    assert result.ok is False
    assert result.proof_ladder_state == "target_unreachable"


# ---------------------------------------------------------------------------
# support
# ---------------------------------------------------------------------------


def test_support_is_local_only(monkeypatch) -> None:
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.support",
        "run",
        payload={"rows": []},
    )
    result = asyncio.run(run_tool("support", [], {}))
    assert result.ok
    assert result.proof_ladder_state == "local_artifact_only"
    assert result.proof_scope == "local_artifact_only"
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# boot-phase
# ---------------------------------------------------------------------------


def test_boot_phase_one_shot(monkeypatch) -> None:
    payload = {
        "miner_ip": "10.0.0.1",
        "device_contact": "get_only",
        "url": "http://10.0.0.1:8080/api/boot/phase",
        "dcentrald_reachable": True,
        "payload": {"substate": "mining"},
    }
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.boot_phase",
        "run",
        output=json.dumps(payload),
    )
    result = asyncio.run(run_tool("boot-phase", ["10.0.0.1"], {}))
    assert result.ok
    assert result.proof_ladder_state == "boot_phase_observed"
    assert result.device_contact == "read"


def test_boot_phase_unreachable(monkeypatch) -> None:
    payload = {
        "miner_ip": "10.0.0.1",
        "device_contact": "get_only",
        "url": "http://10.0.0.1:8080/api/boot/phase",
        "dcentrald_reachable": False,
        "error": "connection refused",
        "payload": None,
    }
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.boot_phase",
        "run",
        output=json.dumps(payload),
    )
    result = asyncio.run(run_tool("boot-phase", ["10.0.0.1"], {}))
    assert result.ok is False
    assert result.proof_ladder_state == "target_unreachable"


def test_boot_phase_watch_terminal_error_is_failure(monkeypatch) -> None:
    output = "\n".join([
        json.dumps({
            "miner_ip": "10.0.0.1",
            "dcentrald_reachable": True,
            "substate": "starting",
            "payload": {"substate": "starting"},
        }),
        json.dumps({
            "miner_ip": "10.0.0.1",
            "dcentrald_reachable": True,
            "substate": "error",
            "payload": {"substate": "error"},
        }),
    ])
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.boot_phase",
        "run",
        output=output,
    )
    result = asyncio.run(
        run_tool("boot-phase", ["10.0.0.1"], {"watch": True, "max_iterations": 5})
    )
    assert result.ok is False
    assert result.proof_ladder_state == "boot_phase_error"
    assert result.rows[-1]["success"] is False


def test_boot_phase_watch_timeout_is_failure(monkeypatch) -> None:
    payload = {
        "miner_ip": "10.0.0.1",
        "dcentrald_reachable": True,
        "substate": "psu_init",
        "payload": {"substate": "psu_init"},
    }
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.boot_phase",
        "run",
        output=json.dumps(payload),
    )
    result = asyncio.run(
        run_tool("boot-phase", ["10.0.0.1"], {"watch": True, "max_iterations": 1})
    )
    assert result.ok is False
    assert result.proof_ladder_state == "boot_phase_timeout"


def test_boot_phase_expected_phase_mismatch_is_failure(monkeypatch) -> None:
    payload = {
        "miner_ip": "10.0.0.1",
        "dcentrald_reachable": True,
        "substate": "asic_enum",
        "payload": {"substate": "asic_enum"},
    }
    _patch_handler(
        monkeypatch,
        "dcent_toolbox.cli.commands.boot_phase",
        "run",
        output=json.dumps(payload),
    )
    result = asyncio.run(
        run_tool("boot-phase", ["10.0.0.1"], {"phase": "mining"})
    )
    assert result.ok is False
    assert result.proof_ladder_state == "expected_phase_not_reached"


def test_boot_phase_requires_target() -> None:
    result = asyncio.run(run_tool("boot-phase", [], {}))
    assert result.ok is False
    assert result.error == "no targets"
