"""Per-wrapper Tool Bridge tests.

Each wrapper invokes the underlying CLI handler. We monkeypatch those
handlers to assert:

* the right Namespace is built (positional + keyword args land),
* ``run_tool`` produces a fully-populated :class:`ToolResult`,
* ``plan_only=True`` is propagated as ``dry_run=True``,
* the captured stdout fires ``on_log`` line-by-line,
* destructive ops emit the lab unit safeguard warning.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from dcent_toolbox.tui.tools import (
    ToolResult,
    list_tools,
    run_tool,
    stream_tool,
)


# ---------------------------------------------------------------------------
# Generic mock helper
# ---------------------------------------------------------------------------


def install_handler_mock(
    monkeypatch: pytest.MonkeyPatch,
    module_path: str,
    func_name: str,
    *,
    rows: list[dict] | None = None,
    state: str = "completed",
    scope: str = "target_observed",
    fail: bool = False,
) -> dict[str, Any]:
    """Patch ``<module_path>.<func_name>`` with a stub that prints a JSON
    envelope similar to what the real CLI handler emits.
    """
    seen: dict[str, Any] = {"calls": 0, "namespace": None}

    def _fake(ns):
        seen["calls"] += 1
        seen["namespace"] = ns
        if fail:
            raise RuntimeError("simulated failure")
        envelope_rows = list(rows or [
            {"ip": "10.0.0.1",
             "success": True,
             "proof_ladder_state": state,
             "proof_scope": scope}
        ])
        print(json.dumps({"results": envelope_rows}))

    module = __import__(module_path, fromlist=[func_name])
    monkeypatch.setattr(module, func_name, _fake)
    return seen


# ---------------------------------------------------------------------------
# Read-only handlers: scan, detect, info
# ---------------------------------------------------------------------------


def test_scan_run_returns_rows(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.scan",
        "run",
        rows=[{"ip": "192.168.1.10", "success": True,
               "proof_ladder_state": "scan_completed",
               "proof_scope": "network_observed"}],
        state="scan_completed",
        scope="network_observed",
    )

    log: list[str] = []
    result = asyncio.run(
        run_tool("scan", [], {"range": "192.168.1.0/24"}, on_log=log.append)
    )
    assert isinstance(result, ToolResult)
    assert result.ok is True
    assert result.proof_ladder_state == "scan_completed"
    assert result.proof_scope == "network_observed"
    assert result.rows and result.rows[0]["ip"] == "192.168.1.10"
    assert result.device_contact == "read"
    assert any("192.168.1.10" in line for line in log)


def test_scan_plan_only_is_dry_run(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.scan",
        "run",
        state="dry_run_ready",
        scope="not_target_contacted",
    )

    result = asyncio.run(
        run_tool("scan", [], {"range": "10.0.0.0/24"}, plan_only=True)
    )
    assert seen["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_info_calls_cli_info(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.info",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "info_collected",
               "proof_scope": "target_observed_info_collected"}],
    )

    result = asyncio.run(run_tool("info", ["10.0.0.1"], {}))
    assert seen["calls"] == 1
    assert seen["namespace"].targets == ["10.0.0.1"]
    assert result.ok is True
    assert result.proof_ladder_state == "info_collected"
    assert result.device_contact == "read"


def test_detect_dry_run(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.detect",
        "run",
        state="dry_run_ready",
        scope="not_target_contacted",
    )

    result = asyncio.run(
        run_tool("detect", ["10.0.0.1"], {}, plan_only=True)
    )
    assert seen["namespace"].dry_run is True
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# Destructive handlers: reboot, flash, install
# ---------------------------------------------------------------------------


def test_reboot_emits_78_safeguard_warning(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.reboot",
        "run",
        rows=[{"ip": "203.0.113.78", "success": True,
               "proof_ladder_state": "command_sent"}],
    )
    log: list[str] = []
    asyncio.run(run_tool("reboot", ["203.0.113.78"], {"yes": True}, on_log=log.append))
    safeguards = [line for line in log if "[safeguard]" in line]
    assert safeguards, f"expected safeguard warning, got log={log}"
    assert "203.0.113.78" in safeguards[0]


def test_reboot_no_safeguard_for_other_host(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.reboot",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    log: list[str] = []
    asyncio.run(run_tool("reboot", ["10.0.0.1"], {"yes": True}, on_log=log.append))
    assert not any("[safeguard]" in line for line in log)


def test_reboot_plan_only_state(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.reboot",
        "run",
        state="dry_run_ready",
        scope="not_target_contacted",
    )
    result = asyncio.run(run_tool("reboot", ["10.0.0.1"], {}, plan_only=True))
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_flash_destructive_contact(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.flash",
        "run",
        rows=[{"target": "10.0.0.1", "success": True,
               "proof_ladder_state": "upload_accepted",
               "flash_state": "verification_pending"}],
        state="upload_accepted",
    )
    result = asyncio.run(
        run_tool("flash", ["10.0.0.1"],
                 {"firmware": "/tmp/x.tar.gz", "yes": True})
    )
    assert result.device_contact == "destructive"


def test_install_plan_only(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.install",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "dry_run_ready",
               "proof_scope": "not_target_contacted"}],
        state="dry_run_ready",
        scope="not_target_contacted",
    )
    result = asyncio.run(
        run_tool("install", ["10.0.0.1"], {}, plan_only=True)
    )
    assert seen["namespace"].dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_install_management_reachable_only_is_schema_read_contact(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.install",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "upload_accepted",
               "proof_scope": "management_reachable_only"}],
        state="upload_accepted",
        scope="management_reachable_only",
    )
    result = asyncio.run(
        run_tool("install", ["10.0.0.1"], {"yes": True}, plan_only=False)
    )
    assert result.proof_scope == "management_reachable_only"
    assert result.device_contact == "read"


# ---------------------------------------------------------------------------
# Write handlers: pools-set, config-set, fan-set
# ---------------------------------------------------------------------------


def test_pools_set_plan_only(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.pools",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "dry_run_ready"}],
        state="dry_run_ready",
    )
    result = asyncio.run(
        run_tool("pools-set", ["10.0.0.1"],
                 {"url": "stratum+tcp://pool", "worker": "wk"},
                 plan_only=True)
    )
    ns = seen["namespace"]
    assert ns.pools_action == "set"
    assert ns.url == "stratum+tcp://pool"
    assert ns.worker == "wk"
    assert ns.dry_run is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.device_contact == "none"


def test_config_set_dispatches_to_config_run(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.config",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "config_written"}],
        state="config_written",
        scope="config_write_acknowledged",
    )
    result = asyncio.run(
        run_tool("config-set", ["10.0.0.1"],
                 {"key": "frequency", "value": "525", "yes": True})
    )
    assert seen["namespace"].config_action == "set"
    assert seen["namespace"].key == "frequency"
    assert seen["namespace"].value == "525"
    assert result.device_contact == "write"


def test_fan_set_uses_run_set(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.fan",
        "run_set",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "config_written"}],
    )
    result = asyncio.run(
        run_tool("fan-set", ["10.0.0.1"],
                 {"percent": 60, "yes": True})
    )
    assert seen["namespace"].percent == 60
    assert seen["namespace"].fan_action == "set"
    assert result.device_contact == "write"


def test_fan_get_uses_run_get(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.fan",
        "run_get",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(run_tool("fan-get", ["10.0.0.1"], {}))
    assert seen["namespace"].fan_action == "get"


def test_tune_profile_uses_run_profile(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.tune",
        "run_profile",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "config_written"}],
    )
    asyncio.run(
        run_tool("tune-profile", ["10.0.0.1"], {"profile": "eco", "yes": True})
    )
    assert seen["namespace"].profile == "eco"
    assert seen["namespace"].tune_action == "profile"


def test_tune_profiles_is_local_only(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.tune",
        "run_list_profiles",
        rows=[{"name": "silent"}],
    )
    result = asyncio.run(run_tool("tune-profiles", [], {"model": "s9"}))
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "local_artifact_only"


# ---------------------------------------------------------------------------
# Recon: fingerprint, probe, eeprom
# ---------------------------------------------------------------------------


def test_fingerprint_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.fingerprint",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "completed"}],
    )
    asyncio.run(run_tool("fingerprint", ["10.0.0.1"], {}))
    assert seen["namespace"].targets == ["10.0.0.1"]


def test_probe_dispatch(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.probe",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    result = asyncio.run(run_tool("probe", ["10.0.0.1"], {"deep_diag": True}))
    assert result.device_contact == "read"


def test_eeprom_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.eeprom",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(run_tool("eeprom", ["10.0.0.1"], {"all_keys": True, "bus": 1}))
    assert seen["namespace"].all_keys is True
    assert seen["namespace"].bus == 1


# ---------------------------------------------------------------------------
# Security: audit, clean, harden
# ---------------------------------------------------------------------------


def test_audit_live_mode(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.audit",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "clean"}],
    )
    result = asyncio.run(run_tool("audit", ["10.0.0.1"], {}))
    assert seen["namespace"].targets == ["10.0.0.1"]
    assert result.device_contact == "read"


def test_audit_firmware_artifact_mode(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.audit",
        "run",
        rows=[{"firmware": "/tmp/x.tar.gz", "success": True,
               "proof_ladder_state": "firmware_artifact_observed_clean"}],
    )
    result = asyncio.run(
        run_tool("audit-firmware", [], {"firmware_path": "/tmp/x.tar.gz"})
    )
    assert seen["namespace"].targets == ["firmware", "/tmp/x.tar.gz"]
    assert result.device_contact == "none"


def test_clean_emits_safeguard_for_78(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.clean",
        "run",
        rows=[{"ip": "203.0.113.78", "success": True}],
    )
    log: list[str] = []
    asyncio.run(run_tool("clean", ["203.0.113.78"], {"yes": True}, on_log=log.append))
    assert any("[safeguard]" in line and "203.0.113.78" in line for line in log)


def test_harden_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.harden",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(
        run_tool("harden", ["10.0.0.1"],
                 {"new_password": "secret", "yes": True})
    )
    assert seen["namespace"].new_password == "secret"


# ---------------------------------------------------------------------------
# Diagnostics: diagnose, backup-{save,restore,nand}
# ---------------------------------------------------------------------------


def test_backup_save_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.backup",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(
        run_tool("backup-save", ["10.0.0.1"], {"output_dir": "out"})
    )
    assert seen["namespace"].backup_action == "save"
    assert seen["namespace"].output_dir == "out"
    assert seen["namespace"].dry_run is False


def test_backup_save_plan_only_is_dry_run(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.backup",
        "run",
        state="dry_run_ready",
        scope="not_target_contacted",
    )
    result = asyncio.run(
        run_tool("backup-save", ["203.0.113.20"], {"output_dir": "out"}, plan_only=True)
    )
    assert seen["namespace"].backup_action == "save"
    assert seen["namespace"].dry_run is True
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "dry_run_ready"


def test_backup_restore_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.backup",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(
        run_tool("backup-restore", ["10.0.0.1"],
                 {"file": "/tmp/bk.json", "yes": True})
    )
    assert seen["namespace"].backup_action == "restore"
    assert seen["namespace"].file == "/tmp/bk.json"


def test_backup_nand_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.backup",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(run_tool("backup-nand", ["10.0.0.1"], {}))
    assert seen["namespace"].backup_action == "nand"
    assert seen["namespace"].dry_run is False


def test_backup_nand_plan_only_is_dry_run(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.backup",
        "run",
        state="dry_run_ready",
        scope="not_target_contacted",
    )
    result = asyncio.run(
        run_tool("backup-nand", ["203.0.113.20"], {}, plan_only=True)
    )
    assert seen["namespace"].backup_action == "nand"
    assert seen["namespace"].dry_run is True
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"


def test_diagnose_dispatch(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.diagnose",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    result = asyncio.run(run_tool("diagnose", ["10.0.0.1"], {}))
    assert result.device_contact == "read"


# ---------------------------------------------------------------------------
# Firmware: unpack, sdcard, package-inspect, build
# ---------------------------------------------------------------------------


def test_unpack_analyze_no_target(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.unpack",
        "run_analyze",
        rows=[{"firmware": "/tmp/fw.tar.gz",
               "proof_ladder_state": "analysis_complete",
               "proof_scope": "local_artifact_only"}],
    )
    result = asyncio.run(run_tool("unpack-analyze", [], {"firmware": "/tmp/fw.tar.gz"}))
    assert result.device_contact == "none"
    assert result.proof_scope == "local_artifact_only"


def test_unpack_extract_passes_filter(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.unpack",
        "run_extract",
        rows=[{"firmware": "/tmp/fw.tar.gz"}],
    )
    asyncio.run(
        run_tool("unpack-extract", [], {
            "firmware": "/tmp/fw.tar.gz",
            "output": "/tmp/out",
            "filter_type": "elf,script",
        })
    )
    assert seen["namespace"].filter_type == ["elf", "script"]


def test_sdcard_build_no_target(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.sdcard",
        "run_build",
        rows=[{"image": "out.img"}],
    )
    result = asyncio.run(
        run_tool("sdcard-build", [], {
            "boot_dir": "/tmp/boot",
            "output": "/tmp/out.img",
        })
    )
    assert result.device_contact == "none"


def test_package_inspect_local_only(monkeypatch) -> None:
    """CE-368: the wrapper consumes the REAL flat inspect_package() object
    (keyed on ``valid``), not the fictional {"results": [...]} envelope."""
    def _fake(ns):
        print(json.dumps({
            "input_path": ns.path, "valid": True, "validity": "valid",
            "proof_ladder_state": "local_artifact_only",
            "inspection_scope": "local_artifact_only",
            "next_step_state": "local_ok_target_action_required",
            "board_target": "bitaxe-gamma", "signature_status": "unsigned",
            "payloads": [], "device_contact": "none",
        }))
    monkeypatch.setattr("dcent_toolbox.cli.commands.package.run_inspect", _fake)
    result = asyncio.run(run_tool("package-inspect", [], {"path": "/tmp/x"}))
    assert result.ok is True
    assert result.proof_ladder_state == "local_artifact_only"
    assert result.device_contact == "none"
    assert result.rows and result.rows[0]["board_target"] == "bitaxe-gamma"


def test_package_inspect_propagates_failure(monkeypatch) -> None:
    """Wave-4 audit MED-4 / CE-368: invalid packages must surface as ok=False,
    read from the real ``valid`` field (not ``success``)."""
    def _fake(ns):
        print(json.dumps({
            "input_path": ns.path, "valid": False, "validity": "invalid",
            "proof_ladder_state": "local_artifact_only",
            "inspection_scope": "local_artifact_only",
            "board_target": "bitaxe-gamma", "signature_status": "unsigned",
            "payloads": [], "device_contact": "none",
            "error": "bad magic",
        }))
    monkeypatch.setattr("dcent_toolbox.cli.commands.package.run_inspect", _fake)
    result = asyncio.run(run_tool("package-inspect", [], {"path": "/tmp/bad"}))
    assert result.ok is False, (
        "Invalid package must surface as ok=False (MED-4 / CE-368)"
    )
    assert result.rows and result.rows[0]["valid"] is False


def test_build_local_only(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.build",
        "run",
        rows=[{"name": "ssh-enabler",
               "proof_ladder_state": "packages_built"}],
        state="packages_built",
        scope="local_artifact_only",
    )
    result = asyncio.run(run_tool("build", [], {}))
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# Unlock handlers: unlock, execute, password
# ---------------------------------------------------------------------------


def test_unlock_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.unlock",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "ssh_enabled_via_unlock"}],
    )
    asyncio.run(
        run_tool("unlock", ["10.0.0.1"], {"method": "pre-july", "yes": True})
    )
    assert seen["namespace"].method == "pre-july"


def test_execute_dispatch(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.execute",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(
        run_tool("execute", ["10.0.0.1"],
                 {"script": "/tmp/x.sh", "yes": True})
    )
    assert seen["namespace"].script == "/tmp/x.sh"


def test_password_dispatch_with_extras(monkeypatch) -> None:
    seen = install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.password",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True}],
    )
    asyncio.run(
        run_tool("password", ["10.0.0.1"],
                 {"extra": "root,admin", "ssh_only": True})
    )
    assert seen["namespace"].extra == ["root", "admin"]
    assert seen["namespace"].ssh_only is True


# ---------------------------------------------------------------------------
# Streaming + concurrency
# ---------------------------------------------------------------------------


def test_stream_tool_yields_lines(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.detect",
        "run",
        rows=[{"ip": "10.0.0.1", "success": True,
               "proof_ladder_state": "firmware_detected"}],
    )

    async def go() -> tuple[list[str], dict]:
        lines: list[str] = []
        sentinel: dict | None = None
        async for line in stream_tool("detect", ["10.0.0.1"], {}):
            if line.startswith("__tool_result__:"):
                sentinel = json.loads(line.split(":", 1)[1])
            else:
                lines.append(line)
        return lines, sentinel  # type: ignore[return-value]

    lines, sentinel = asyncio.run(go())
    assert sentinel is not None
    assert sentinel["ok"] is True
    # At least one captured stdout line should have been streamed.
    assert any("10.0.0.1" in line for line in lines)


def test_stream_tool_delivers_queued_final_line_before_result(monkeypatch) -> None:
    from dcent_toolbox.tui.tools import registry

    async def mocked_run(name, targets, args, *, plan_only, on_log):
        asyncio.get_running_loop().call_soon(on_log, "final preflight output")
        return ToolResult(
            ok=True, proof_ladder_state="dry_run_ready", proof_scope="not_target_contacted",
            summary="Plan ready", targets=[],
        )

    monkeypatch.setattr(registry, "run_tool", mocked_run)

    async def collect():
        return [line async for line in stream_tool("install", [], {}, plan_only=True)]

    lines = asyncio.run(collect())
    assert lines[0] == "final preflight output"
    assert lines[1].startswith("__tool_result__:")
    assert len(lines) == 2


def test_concurrency_cap_limits_parallel(monkeypatch) -> None:
    """The global semaphore (default 8) limits how many tool calls overlap."""
    from dcent_toolbox.tui.tools import _invoke

    _invoke.set_global_concurrency(2)
    in_flight = 0
    max_in_flight = 0
    import threading

    lock = threading.Lock()

    def _slow_handler(_ns):
        nonlocal in_flight, max_in_flight
        with lock:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
        import time
        time.sleep(0.05)
        with lock:
            in_flight -= 1
        print(json.dumps({"results": [{"ip": "x", "success": True}]}))

    import dcent_toolbox.cli.commands.info as info_mod
    monkeypatch.setattr(info_mod, "run", _slow_handler)

    async def go() -> None:
        await asyncio.gather(*[
            run_tool("info", [f"10.0.0.{i}"], {}) for i in range(6)
        ])

    asyncio.run(go())
    _invoke.set_global_concurrency(8)
    assert max_in_flight <= 2, f"semaphore did not cap concurrency: peak={max_in_flight}"


def test_run_tool_handler_failure_returns_failed_result(monkeypatch) -> None:
    install_handler_mock(
        monkeypatch,
        "dcent_toolbox.cli.commands.info",
        "run",
        fail=True,
    )
    result = asyncio.run(run_tool("info", ["10.0.0.1"], {}))
    assert result.ok is False
    assert result.error and "simulated failure" in result.error
    assert result.proof_ladder_state == "failed"


# ---------------------------------------------------------------------------
# Wave-4 audit SAFETY-2 — destructive wrappers must NOT default yes=True
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "tool_name,module_path,func_name,target_kwargs",
    [
        ("install", "dcent_toolbox.cli.commands.install", "run", {}),
        ("flash", "dcent_toolbox.cli.commands.flash", "run", {
            "firmware": "/tmp/x"
        }),
        ("execute", "dcent_toolbox.cli.commands.execute", "run", {
            "script": "/tmp/x"
        }),
        ("unlock", "dcent_toolbox.cli.commands.unlock", "run", {}),
        ("clean", "dcent_toolbox.cli.commands.clean", "run", {}),
        ("harden", "dcent_toolbox.cli.commands.harden", "run", {}),
        ("pools-set", "dcent_toolbox.cli.commands.pools", "run", {
            "url": "stratum+tcp://x:1", "user": "u"
        }),
        ("config-set", "dcent_toolbox.cli.commands.config", "run", {
            "key": "k", "value": "v"
        }),
        ("reboot", "dcent_toolbox.cli.commands.reboot", "run", {}),
        ("fan-set", "dcent_toolbox.cli.commands.fan", "run_set", {
            "percent": 50
        }),
        ("fan-auto", "dcent_toolbox.cli.commands.fan", "run_auto", {}),
        ("tune-profile", "dcent_toolbox.cli.commands.tune", "run_profile", {
            "profile": "eco"
        }),
        ("tune-set", "dcent_toolbox.cli.commands.tune", "run_set", {
            "freq": 650, "voltage": 1300
        }),
        ("backup-restore", "dcent_toolbox.cli.commands.backup", "run", {
            "archive": "/tmp/x"
        }),
    ],
)
def test_destructive_wrappers_default_yes_false_when_caller_omits(
    monkeypatch, tool_name, module_path, func_name, target_kwargs
) -> None:
    """SAFETY-2 — explicit authorization must come from the caller.

    Wrappers used to compute ``yes=args.get("yes", not plan_only)`` so
    that an absent ``yes`` in non-plan mode silently flipped to True.
    That bypassed the operator's authorization gate from any script
    path that calls ``run_tool`` without an explicit ``yes`` key.
    Post-fix: omitted ``yes`` defaults to False regardless of plan_only.
    """
    seen = install_handler_mock(monkeypatch, module_path, func_name)
    # No 'yes' key in args. plan_only=False (execute mode).
    args = dict(target_kwargs)
    asyncio.run(
        run_tool(tool_name, ["10.0.0.1"], args, plan_only=False)
    )
    ns = seen["namespace"]
    assert ns is not None, f"{tool_name}: handler was not invoked"
    yes_attr = getattr(ns, "yes", None)
    # yes attribute must be present and False (NOT True).
    assert yes_attr is False, (
        f"{tool_name}: namespace.yes = {yes_attr!r}; "
        "explicit caller authorization is required. SAFETY-2 regression."
    )
