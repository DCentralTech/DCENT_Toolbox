"""Feed recorded device responses into the fleet command's normal consent flow."""
import asyncio
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from dcent_toolbox import core
from dcent_toolbox.transport import http


@pytest.fixture
def client(monkeypatch):
    path = Path(__file__).absolute().parents[1] / "src/dcent_toolbox/cli/commands/fleet.py"
    local_core = path.parents[2] / "core"
    monkeypatch.setattr(core, "__path__", [str(local_core), *core.__path__])
    spec = importlib.util.spec_from_file_location("dcent_toolbox.cli.commands.b7_fleet", path)
    fleet = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, fleet)
    spec.loader.exec_module(fleet)
    post = AsyncMock(return_value=SimpleNamespace(status_code=202))
    monkeypatch.setattr(fleet, "http_post", post)
    monkeypatch.setattr(http, "issue_bearer_session", AsyncMock(return_value="fixture"))
    return fleet, post


SCOPE = "ds-mining-v1@02:00:00:00:00:01@bitaxe-ultra@205@esp-pool-single@" + "12" * 32


@pytest.mark.parametrize("mode", ["plan", "generic", "install", "other-device", "wrong-pcb",
                                  "declined", "unclaimed", "accept", "revoke"])
def test_per_device_runtime_decision(monkeypatch, client, mode):
    fleet, post = client
    board = "205"
    accepted = [SCOPE]
    revoked = []
    if mode in ("plan", "declined"):
        accepted = []
    if mode == "other-device":
        accepted = [SCOPE.replace("02:00:00:00:00:01", "02:00:00:00:00:02")]
    if mode == "install":
        accepted = [SCOPE.replace("ds-mining-v1", "ds-install-v2")]
    if mode == "generic":
        accepted = ["lab"]
    if mode == "wrong-pcb":
        board = "204"
    if mode == "revoke":
        accepted, revoked = [], [SCOPE]
    if mode == "unclaimed":
        monkeypatch.setattr(http, "issue_bearer_session", AsyncMock(return_value=None))
    monkeypatch.setattr(fleet, "http_get_json", AsyncMock(return_value={
        "ds4432uScope": SCOPE, "ds4432uRisk": "fixture electrical warning",
        "ds4432uChallenge": "device-challenge", "boardVersion": "205",
        "ds4432uAccepted": mode == "revoke"}))
    warnings = []
    row = asyncio.run(fleet.device_rail_decision("192.0.2.1", accepted, revoked,
        plan_only=mode == "plan", confirmed_revision=board, owner_password=lambda _: "",
        show=warnings.append))
    assert "fixture electrical warning" in warnings[0] and SCOPE in warnings[0]
    assert row["submitted"] == (mode in ("accept", "revoke"))
    if mode in ("accept", "revoke"):
        post.assert_awaited_once()
        headers = post.await_args.kwargs["headers"]
        assert headers["X-DCENT-Rail-Action"] == f"--{mode}-ds4432u-risk"
        assert headers["X-DCENT-PCB-Revision"] == "205"
        assert headers["X-DCENT-Rail-Scope"] == SCOPE
        assert headers["X-DCENT-Rail-Challenge"] == "device-challenge"
        assert ("reboot pending" in row["detail"]) == (mode == "accept")
    else:
        post.assert_not_awaited()


@pytest.mark.parametrize("mode", ["plan", "accept", "revoke", "install-scope", "bulk"])
def test_wizard_requires_one_device_and_running_image_decision(client, monkeypatch, mode):
    fleet, post = client
    path = Path(__file__).absolute().parents[1] / "src/dcent_toolbox/tui/tools/wrappers/fleet.py"
    spec = importlib.util.spec_from_file_location("dcent_toolbox.tui.tools.wrappers.b7_fleet", path)
    wizard = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, wizard)
    spec.loader.exec_module(wizard)
    monkeypatch.setattr(wizard, "cli_fleet", fleet)
    info = AsyncMock(return_value={
        "ds4432uScope": SCOPE, "ds4432uRisk": "fixture electrical warning",
        "ds4432uChallenge": "fixture", "boardVersion": "205", "ds4432uAccepted": mode == "revoke"})
    monkeypatch.setattr(fleet, "http_get_json", info)
    targets = ["192.0.2.1", "192.0.2.2"] if mode == "bulk" else ["192.0.2.1"]
    scope = SCOPE.replace("ds-mining-v1", "ds-install-v2") if mode == "install-scope" else SCOPE
    flag = "revoke_ds4432u_risk" if mode == "revoke" else "accept_ds4432u_risk"
    warnings = []
    result = asyncio.run(wizard._run_fleet_rail(targets=targets, args={flag: scope, "pcb_revision": "205"},
                            plan_only=mode == "plan", on_log=warnings.append))
    assert wizard._FLEET_RAIL_SPEC.supports_bulk is False
    assert result.ok == (mode in ("plan", "accept", "revoke"))
    assert post.await_count == (1 if mode in ("accept", "revoke") else 0)
    if mode == "bulk":
        info.assert_not_awaited()
        assert result.rows == []
    else:
        assert "fixture electrical warning" in warnings[0] and SCOPE in warnings[0]
        assert result.rows[0]["device"] == targets[0]
