"""backup nand --plan must not contact a miner."""

from __future__ import annotations

import argparse
import asyncio
import json

from dcent_toolbox.cli.commands import backup as backup_cmd
from dcent_toolbox.core.miner import Miner


def test_backup_nand_plan_does_not_contact_miner(monkeypatch):
    miners = [Miner(ip="203.0.113.20")]
    monkeypatch.setattr(backup_cmd, "get_targets", lambda args: miners)

    async def fail_detect(*_a, **_k):
        raise AssertionError("detect_firmware must not run during backup nand --plan")

    async def fail_mtd(*_a, **_k):
        raise AssertionError("list_mtd_partitions must not run during backup nand --plan")

    monkeypatch.setattr(backup_cmd, "detect_firmware", fail_detect)
    monkeypatch.setattr(backup_cmd, "list_mtd_partitions", fail_mtd)

    args = argparse.Namespace(dry_run=True, password=None, output_format="table")
    console = backup_cmd.Console(record=True, force_terminal=False)
    backup_cmd._run_nand(args, console)
    out = console.export_text()
    assert "No SSH" in out or "no NAND write" in out.lower() or "partition-map" in out
    assert "203.0.113.20" in out
    assert "--yes" not in out


def test_backup_nand_plan_json_envelope_has_no_contact(monkeypatch, capsys):
    miners = [Miner(ip="203.0.113.20")]
    monkeypatch.setattr(backup_cmd, "get_targets", lambda args: miners)

    async def fail_detect(*_a, **_k):
        raise AssertionError("detect_firmware must not run during backup nand --plan")

    monkeypatch.setattr(backup_cmd, "detect_firmware", fail_detect)
    args = argparse.Namespace(dry_run=True, password=None, output_format="json")
    backup_cmd._run_nand(args, backup_cmd.Console(record=True, force_terminal=False))
    payload = json.loads(capsys.readouterr().out)
    assert payload["results"][0]["ip"] == "203.0.113.20"
    assert payload["results"][0]["success"] is True
    assert payload["results"][0]["proof_ladder_state"] == "dry_run_ready"
    assert payload["results"][0]["proof_scope"] == "not_target_contacted"


def test_tui_backup_nand_spec_has_plan_mode():
    from dcent_toolbox.tui.tools.wrappers.diagnostics import _BACKUP_NAND_SPEC

    assert _BACKUP_NAND_SPEC.has_plan_mode is True
    assert _BACKUP_NAND_SPEC.name == "backup-nand"


def test_tui_backup_nand_plan_only_does_not_ssh(monkeypatch):
    from dcent_toolbox.cli.commands import backup as cli_backup
    from dcent_toolbox.tui.tools.wrappers.diagnostics import _run_backup_nand

    async def fail_detect(*_a, **_k):
        raise AssertionError("detect_firmware must not run during TUI backup-nand plan")

    async def fail_mtd(*_a, **_k):
        raise AssertionError(
            "list_mtd_partitions must not run during TUI backup-nand plan"
        )

    monkeypatch.setattr(cli_backup, "detect_firmware", fail_detect)
    monkeypatch.setattr(cli_backup, "list_mtd_partitions", fail_mtd)

    result = asyncio.run(
        _run_backup_nand(
            targets=["203.0.113.20"],
            args={},
            plan_only=True,
            on_log=None,
        )
    )
    assert result.ok is True
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"
    assert "Plan:" in (result.summary or "")
    assert "--yes" not in (result.summary or "")


def test_tui_click_requires_confirm_backup_nand_not_info():
    from dcent_toolbox.tui.tools import (
        ToolSpec,
        ssh_read_requires_plan,
        tui_click_requires_confirm,
    )
    from dcent_toolbox.tui.tools.wrappers.diagnostics import (
        _BACKUP_NAND_SPEC,
        _BACKUP_SAVE_SPEC,
        _DIAGNOSE_SPEC,
        _S99VERIFY_FETCH_SPEC,
    )

    assert ssh_read_requires_plan("diagnose") is True
    assert ssh_read_requires_plan("backup-save") is True
    assert ssh_read_requires_plan("s99verify-fetch") is True
    assert ssh_read_requires_plan("info") is True
    assert ssh_read_requires_plan("pools-get") is True
    assert ssh_read_requires_plan("fan-get") is True
    assert ssh_read_requires_plan("tune-get") is True
    assert ssh_read_requires_plan("audit") is True
    assert ssh_read_requires_plan("fingerprint") is True
    assert tui_click_requires_confirm(_BACKUP_NAND_SPEC) is True
    assert tui_click_requires_confirm(_DIAGNOSE_SPEC) is True
    assert tui_click_requires_confirm(_BACKUP_SAVE_SPEC) is True
    assert tui_click_requires_confirm(_S99VERIFY_FETCH_SPEC) is True
    scan = ToolSpec(
        name="scan",
        title="Scan",
        risk="read",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=True,
    )
    assert tui_click_requires_confirm(scan) is False
    write = ToolSpec(
        name="reboot",
        title="Reboot",
        risk="write",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=True,
    )
    assert tui_click_requires_confirm(write) is True


def test_backup_save_plan_does_not_contact_or_write(monkeypatch, tmp_path):
    miners = [Miner(ip="203.0.113.20")]
    monkeypatch.setattr(backup_cmd, "get_targets", lambda args: miners)

    async def fail_detect(*_a, **_k):
        raise AssertionError("detect_firmware must not run during backup save --plan")

    async def fail_http(*_a, **_k):
        raise AssertionError("HTTP must not run during backup save --plan")

    monkeypatch.setattr(backup_cmd, "detect_firmware", fail_detect)
    monkeypatch.setattr(backup_cmd, "_is_bitaxe", fail_http)
    args = argparse.Namespace(
        dry_run=True,
        password=None,
        output_format="json",
        output_dir=str(tmp_path),
        output_file=None,
    )
    backup_cmd._run_save(args, backup_cmd.Console(record=True, force_terminal=False))
    assert list(tmp_path.iterdir()) == []


def test_tui_backup_save_plan_only_does_not_ssh(monkeypatch):
    from dcent_toolbox.cli.commands import backup as cli_backup
    from dcent_toolbox.tui.tools.wrappers.diagnostics import _run_backup_save

    async def fail_detect(*_a, **_k):
        raise AssertionError("detect_firmware must not run during TUI backup-save plan")

    monkeypatch.setattr(cli_backup, "detect_firmware", fail_detect)
    monkeypatch.setattr(cli_backup, "_is_bitaxe", fail_detect)
    result = asyncio.run(
        _run_backup_save(
            targets=["203.0.113.20"],
            args={"output_dir": "backups"},
            plan_only=True,
            on_log=None,
        )
    )
    assert result.ok is True
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "dry_run_ready"


def test_after_args_diagnose_and_save_push_confirm():
    from dcent_toolbox.tui.screens.main import MainScreen
    from dcent_toolbox.tui.tools.wrappers.diagnostics import (
        _BACKUP_SAVE_SPEC,
        _DIAGNOSE_SPEC,
    )
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []

        def push_screen(self, modal, _cb=None):
            self.pushed.append(modal)

    class _Host:
        def __init__(self) -> None:
            self.app = _App()
            self._enable_fx = False
            self.direct: list[str] = []

        def _start_output_panel(self, spec, targets):
            return None

        def _run_tool_direct(self, spec, targets, args):
            self.direct.append(spec.name)

    for spec in (_DIAGNOSE_SPEC, _BACKUP_SAVE_SPEC):
        host = _Host()
        MainScreen._after_args(host, spec, ["203.0.113.20"], {})  # type: ignore[arg-type]
        assert host.direct == [], spec.name
        assert isinstance(host.app.pushed[0], ProofLadderConfirm), spec.name


def test_after_args_backup_nand_pushes_confirm_not_direct():
    from dcent_toolbox.tui.screens.main import MainScreen
    from dcent_toolbox.tui.tools.wrappers.diagnostics import _BACKUP_NAND_SPEC
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []

        def push_screen(self, modal, _cb=None):
            self.pushed.append(modal)

    class _Host:
        def __init__(self) -> None:
            self.app = _App()
            self._enable_fx = False
            self.direct: list[str] = []

        def _start_output_panel(self, spec, targets):
            return None

        def _run_tool_direct(self, spec, targets, args):
            self.direct.append(spec.name)

    host = _Host()
    MainScreen._after_args(host, _BACKUP_NAND_SPEC, ["203.0.113.20"], {})  # type: ignore[arg-type]
    assert host.direct == []
    assert len(host.app.pushed) == 1
    assert isinstance(host.app.pushed[0], ProofLadderConfirm)


def test_after_fleet_args_backup_nand_does_not_live_read():
    from dcent_toolbox.tui.tools.wrappers.diagnostics import _BACKUP_NAND_SPEC
    from dcent_toolbox.tui.wave4_fleet_screen_mixin import _after_fleet_args
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    from dcent_toolbox.tui.widgets.fleet_plan import FleetPlanTable

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []

        def push_screen(self, modal, _cb=None):
            self.pushed.append(modal)

    class _Host:
        def __init__(self) -> None:
            self.app = _App()
            self._enable_fx = False
            self.read: list[str] = []

    host = _Host()

    def _fake_read(self, spec, targets, args):
        host.read.append(spec.name)

    import dcent_toolbox.tui.wave4_fleet_screen_mixin as fleet_mod

    orig = fleet_mod._run_fleet_read
    fleet_mod._run_fleet_read = _fake_read
    try:
        _after_fleet_args(host, _BACKUP_NAND_SPEC, ["203.0.113.20"], {})
    finally:
        fleet_mod._run_fleet_read = orig
    assert host.read == []
    assert len(host.app.pushed) == 1
    assert isinstance(host.app.pushed[0], (ProofLadderConfirm, FleetPlanTable))


def test_backup_nand_plan_flag_parses():
    parser = argparse.ArgumentParser()
    backup_cmd.register(parser.add_subparsers())
    ns = parser.parse_args(["backup", "nand", "203.0.113.20", "--plan"])
    assert ns.backup_action == "nand"
    assert ns.dry_run is True
