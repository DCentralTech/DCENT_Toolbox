# SPDX-License-Identifier: GPL-3.0-only
import asyncio
import hashlib
import json
from pathlib import Path
import sys

import pytest

from dcent_toolbox.core.stock_revert_ssh import StockRevertSshConfig
from dcent_toolbox.tui.widgets import revert_to_stock_wizard as gui
from tests.test_stock_revert_cli import saved_source  # noqa: F401


@pytest.fixture
def wizard(saved_source, tmp_path, monkeypatch):  # noqa: F811 - imported pytest fixture
    root = tmp_path / "companion"
    (root / "scripts").mkdir(parents=True)
    original = Path(__file__).resolve().parents[2] / "dcentos/scripts/revert_to_stock_host.py"
    (root / "scripts/revert_to_stock_host.py").write_bytes(original.read_bytes())
    monkeypatch.setattr(gui, "_dcentos_source_root", lambda: root)
    monkeypatch.setattr(Path, "home", classmethod(lambda _cls: tmp_path))
    config = StockRevertSshConfig("192.0.2.79", tmp_path / "known_hosts", "a" * 64,
                                  password="owner-secret-never-argv")
    result = gui.RevertToStockWizard(initial_target=config.host, ssh_config=config)
    result._chosen_artifact = saved_source[2]
    result._board_family = "am3-aml"
    result._acknowledgment_typed = True
    result._confirmed = True
    result._advance = lambda _step: None
    result._log_line = lambda _line: None
    return result, root


def run(wizard):
    asyncio.run(gui.RevertToStockWizard._run_revert_script.__wrapped__(wizard))


@pytest.mark.parametrize("fault", ["missing", "modified", "directory", "unconfirmed", "wrong-host", "wrong-source"])
def test_refuses_before_child_creation(wizard, monkeypatch, fault):
    instance, root = wizard
    script = root / "scripts/revert_to_stock_host.py"
    if fault == "missing": script.unlink()
    if fault == "modified": script.write_text("raise SystemExit('unreviewed')")
    if fault == "directory":
        script.unlink()
        script.mkdir()
    if fault == "unconfirmed": instance._confirmed = False
    if fault == "wrong-host": instance._target_ip = "192.0.2.80"
    if fault == "wrong-source": (instance._chosen_artifact / "source.json").write_bytes(b"{}")
    async def no_child(*_args, **_kwargs):
        pytest.fail("refused input reached a subprocess")
    monkeypatch.setattr(gui.asyncio, "create_subprocess_exec", no_child)
    run(instance)
    assert instance._final_result.ok is False


def test_executes_private_pinned_host_launcher_and_reports_transaction_state(wizard, monkeypatch):
    instance, root = wizard
    snapshots = []
    original = (root / "scripts/revert_to_stock_host.py").read_bytes()
    class Child:
        returncode = 0
        async def communicate(self):
            return json.dumps({"state": "stock_restored_boot_pending", "proof_ladder_state": "stock_restored_boot_pending"}).encode(), b""
    async def child(*argv, **kwargs):
        assert argv[0] == sys.executable
        script = Path(argv[1])
        assert not script.is_relative_to(root)
        assert script.read_bytes() == original
        snapshots.append(script)
        assert "--source" in argv and "--workspace" in argv and "--yes" in argv
        assert "--artifact" not in argv
        assert not any("owner-secret" in str(value) for value in argv)
        assert kwargs["env"]["DCENT_STOCK_REVERT_PASSWORD"] == "owner-secret-never-argv"
        (root / "scripts/revert_to_stock_host.py").write_bytes(b"changed after pin")
        assert hashlib.sha256(script.read_bytes()).digest() == hashlib.sha256(original).digest()
        return Child()
    monkeypatch.setattr(gui.asyncio, "create_subprocess_exec", child)
    run(instance)
    assert instance._final_result.ok
    assert instance._final_result.proof_ladder_state == "stock_restored_boot_pending"
    assert all(not path.exists() for path in snapshots)
