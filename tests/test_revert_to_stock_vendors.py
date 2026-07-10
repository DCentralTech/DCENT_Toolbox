"""Tests for the W3 (2026-06-02) per-vendor revert-to-stock generalization and
the `--auto-unlock` universal-onboarding chain in `dcent install`.

All tests are OFFLINE: SSH / VNish-API / firmware-detection are mocked. No live
miner is contacted. These pin:

  * `_revert_route_for_firmware` returns the right route for every supported
    source firmware (DCENTOS / LUXOS / BraiinsOS / VNish), and the back-compat
    `_revert_command_for_firmware` shim still returns SSH `(command, route_id)`.
  * The generalized `_run_revert_ssh_command` is NO LONGER hardcoded to
    `/uninstall.sh` — it honors a per-route presence guard and embeds it in the
    remote command.
  * The VNish revert branch uses the dashd REST API (auth + firmware/remove),
    reports honest proof-ladder states, and only claims `rollback_committed`
    after a re-fingerprint observes stock Bitmain.
  * `--auto-unlock` dry-run emits the chained revert->install plan with the
    correct proof-ladder vocabulary, and the execute path fail-closes without
    `--yes`.
"""

from __future__ import annotations

import argparse
import asyncio
import json

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# 1. Route registry — per-firmware revert routes
# ---------------------------------------------------------------------------

def test_revert_route_for_dcentos_and_luxos_unchanged():
    dcent = install_command._revert_route_for_firmware(FirmwareType.DCENTOS)
    assert dcent is not None
    assert dcent.transport == "ssh"
    assert dcent.command == "sh /uninstall.sh --confirm-uninstall"
    assert dcent.route_id == "dcentos-uninstall.sh"
    assert dcent.guard == "[ -f /uninstall.sh ]"

    lux = install_command._revert_route_for_firmware(FirmwareType.LUXOS)
    assert lux is not None
    assert lux.transport == "ssh"
    assert lux.command == "sh /uninstall.sh"
    assert lux.route_id == "luxos-uninstall.sh"
    assert lux.guard == "[ -f /uninstall.sh ]"


def test_revert_route_for_braiinsos_is_recovery_ssh():
    route = install_command._revert_route_for_firmware(FirmwareType.BRAIINSOS)
    assert route is not None
    assert route.transport == "ssh"
    assert route.route_id == "braiinsos-restore2factory-recovery"
    # restore2factory enters recovery via `miner run_recovery` after fw_setenv.
    assert route.command == "miner run_recovery"
    # The recovery-mode entry guard must NOT be the /uninstall.sh check.
    assert "uninstall.sh" not in route.guard
    assert "miner" in route.guard
    # The full recovery-restore drive is RE'd but not live-validated.
    assert route.needs_recovery is True


def test_revert_route_for_vnish_is_rest_api():
    route = install_command._revert_route_for_firmware(FirmwareType.VNISH)
    assert route is not None
    assert route.transport == "vnish_api"
    assert route.route_id == "vnish-firmware-remove"
    # The on-miner helper is the SSH-equivalent fallback command.
    assert "remove_firmware" in route.command
    assert route.needs_recovery is False


def test_revert_command_shim_returns_ssh_routes_only():
    # Back-compat shim: SSH routes return (command, route_id) ...
    assert install_command._revert_command_for_firmware(FirmwareType.DCENTOS) == (
        "sh /uninstall.sh --confirm-uninstall",
        "dcentos-uninstall.sh",
    )
    assert install_command._revert_command_for_firmware(FirmwareType.BRAIINSOS) == (
        "miner run_recovery",
        "braiinsos-restore2factory-recovery",
    )
    # ... and the VNish REST route is NOT an SSH command, so the shim returns None.
    assert install_command._revert_command_for_firmware(FirmwareType.VNISH) is None


# ---------------------------------------------------------------------------
# 2. Generalized SSH runner — no longer hardcoded to /uninstall.sh
# ---------------------------------------------------------------------------

def test_ssh_runner_embeds_custom_guard_not_uninstall_sh(monkeypatch):
    captured = {}

    async def _ssh(ip, user, pwd, cmd, timeout=30.0):
        captured["cmd"] = cmd
        return "DCENT_REVERT_DONE"

    monkeypatch.setattr(install_command, "ssh_command", _ssh)

    miner = Miner(ip="10.0.0.5")
    miner.firmware = FirmwareType.BRAIINSOS
    miner.credentials = ("root", "root")

    ok, auth = asyncio.run(
        install_command._run_revert_ssh_command(
            miner,
            password="",
            command="miner run_recovery",
            guard="command -v miner >/dev/null 2>&1",
        )
    )

    assert ok is True
    assert auth == "root@10.0.0.5"
    # The remote shell must test the custom guard, not /uninstall.sh.
    assert "command -v miner" in captured["cmd"]
    assert "[ -f /uninstall.sh ]" not in captured["cmd"]
    assert "miner run_recovery" in captured["cmd"]
    assert "DCENT_REVERT_DONE" in captured["cmd"]


def test_ssh_runner_default_guard_is_uninstall_sh(monkeypatch):
    """Omitting the guard preserves the original /uninstall.sh behavior
    byte-for-byte (so DCENTOS/LUXOS callers are unchanged)."""
    captured = {}

    async def _ssh(ip, user, pwd, cmd, timeout=30.0):
        captured["cmd"] = cmd
        return "DCENT_REVERT_DONE"

    monkeypatch.setattr(install_command, "ssh_command", _ssh)

    miner = Miner(ip="10.0.0.6")
    miner.firmware = FirmwareType.DCENTOS
    miner.credentials = ("root", "root")

    ok, _ = asyncio.run(
        install_command._run_revert_ssh_command(
            miner, password="", command="sh /uninstall.sh",
        )
    )
    assert ok is True
    assert captured["cmd"].startswith("if [ -f /uninstall.sh ]; then")


def test_ssh_runner_guard_miss_reports_failure(monkeypatch):
    async def _ssh(ip, user, pwd, cmd, timeout=30.0):
        # Guard failed on the unit → helper echoes the MISSING sentinel.
        return "DCENT_REVERT_MISSING"

    monkeypatch.setattr(install_command, "ssh_command", _ssh)

    miner = Miner(ip="10.0.0.7")
    miner.firmware = FirmwareType.LUXOS
    miner.credentials = ("root", "root")

    ok, auth = asyncio.run(
        install_command._run_revert_ssh_command(
            miner, password="", command="sh /uninstall.sh", guard="[ -f /nope ]",
        )
    )
    assert ok is False
    assert auth == ""


# ---------------------------------------------------------------------------
# 3. BraiinsOS revert route — dry-run + SSH execution
# ---------------------------------------------------------------------------

def test_revert_braiinsos_dry_run_marks_recovery_pending(monkeypatch):
    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS
        miner.model = "Antminer S9"
        return miner

    monkeypatch.setattr(install_command, "detect_firmware", _detect)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="192.168.0.10"),
            password="",
            dry_run=True,
            poll_interval_s=0,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "dry_run_ready"
    assert payload["route_id"] == "braiinsos-restore2factory-recovery"
    assert payload["command"] == "miner run_recovery"
    # Honest: the BraiinsOS recovery-restore drive still needs hardware confirmation.
    assert "requires hardware confirmation" in payload["observed"]


def test_revert_braiinsos_exec_uses_custom_guard_and_confirms_stock(monkeypatch):
    calls = {"ssh": 0, "wait": 0}

    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS
        return miner

    async def _ssh(miner, password, command, guard="[ -f /uninstall.sh ]"):
        calls["ssh"] += 1
        assert command == "miner run_recovery"
        # The BraiinsOS guard is the recovery-helper presence check, NOT
        # /uninstall.sh.
        assert "uninstall.sh" not in guard
        assert "miner" in guard
        return True, f"root@{miner.ip}"

    async def _wait(ip, password, timeout_s, poll_interval_s):
        calls["wait"] += 1
        stock = Miner(ip=ip)
        stock.firmware = FirmwareType.STOCK_BITMAIN
        stock.model = "Antminer S9"
        return stock

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_run_revert_ssh_command", _ssh)
    monkeypatch.setattr(install_command, "_wait_for_stock_bitmain", _wait)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="192.168.0.11"), password="", poll_interval_s=0,
            # HS-1: BraiinsOS needs_recovery route requires the explicit lab
            # override to reach the SSH execute path (see the blocked test below).
            accept_unvalidated_recovery=True,
        )
    )

    assert payload["success"] is True
    assert payload["revert_state"] == "stock_observed"
    assert payload["proof_ladder_state"] == "rollback_committed"
    assert calls == {"ssh": 1, "wait": 1}


def test_revert_braiinsos_blocked_without_recovery_override(monkeypatch):
    # HS-1: the BraiinsOS needs_recovery route (miner run_recovery) is refused
    # BEFORE any miner contact unless --accept-unvalidated-recovery-revert, so a
    # working unit can't be stranded in recovery mode. Prove NO SSH/poll happens.
    calls = {"ssh": 0, "wait": 0}

    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS
        return miner

    async def _ssh(*a, **k):
        calls["ssh"] += 1
        return True, "root@x"

    async def _wait(*a, **k):
        calls["wait"] += 1
        return None

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_run_revert_ssh_command", _ssh)
    monkeypatch.setattr(install_command, "_wait_for_stock_bitmain", _wait)

    payload = asyncio.run(
        install_command._revert_to_stock_one(
            Miner(ip="192.168.0.12"), password="", poll_interval_s=0,
        )
    )

    assert payload["success"] is False
    assert payload["revert_state"] == "blocked_needs_live_validation"
    assert calls == {"ssh": 0, "wait": 0}  # refused before any contact
    assert "accept-preview-recovery-revert" in payload["next_action"]


# ---------------------------------------------------------------------------
# 4. VNish revert route — REST API auth + firmware/remove + verify
# ---------------------------------------------------------------------------

def test_revert_vnish_exec_uses_rest_api_and_confirms_stock(monkeypatch):
    calls = {"auth": 0, "remove": 0, "wait": 0}

    async def _detect(miner: Miner, password=None):
        miner.firmware = FirmwareType.VNISH
        miner.model = "Antminer S19j Pro"
        miner.credentials = ("root", "admin")
        return miner

    async def _auth(ip, password="admin"):
        calls["auth"] += 1
        assert password == "admin"
        return "fake-bearer-token"

    async def _remove(ip, password="admin"):
        calls["remove"] += 1
        return True, "200 RebootAfter"

    async def _wait(ip, password, timeout_s, poll_interval_s):
        calls["wait"] += 1
        stock = Miner(ip=ip)
        stock.firmware = FirmwareType.STOCK_BITMAIN
        stock.model = "Antminer S19j Pro"
        return stock

    monkeypatch.setattr(install_command, "detect_firmware", _detect)
    monkeypatch.setattr(install_command, "_wait_for_stock_bitmain", _wait)

    # Drive the VNish API branch directly with injected auth/remove seams so no
    # network/hardware is touched.
    miner = Miner(ip="192.168.0.20")
    asyncio.run(install_command.detect_firmware(miner))
    route = install_command._revert_route_for_firmware(miner.firmware)
    payload = {
        "ip": miner.ip,
        "source_firmware": miner.firmware.value,
        "success": False,
    }

    result = asyncio.run(
        install_command._revert_vnish_api(
            miner, payload, route, timeout_s=10.0, poll_interval_s=0,
            _auth_fn=_auth, _remove_fn=_remove,
        )
    )

    assert result["success"] is True
    assert result["revert_state"] == "stock_observed"
    assert result["proof_ladder_state"] == "rollback_committed"
    assert calls == {"auth": 1, "remove": 1, "wait": 1}


def test_revert_vnish_auth_failure_is_failed_not_success(monkeypatch):
    async def _auth(ip, password="admin"):
        return None  # auth failed

    async def _remove(ip, password="admin"):
        raise AssertionError("remove must not run when auth fails")

    miner = Miner(ip="192.168.0.21")
    miner.firmware = FirmwareType.VNISH
    route = install_command._revert_route_for_firmware(FirmwareType.VNISH)
    payload = {"ip": miner.ip, "source_firmware": "vnish", "success": False}

    result = asyncio.run(
        install_command._revert_vnish_api(
            miner, payload, route, timeout_s=10.0, poll_interval_s=0,
            _auth_fn=_auth, _remove_fn=_remove,
        )
    )

    assert result["success"] is False
    assert result["revert_state"] == "failed"
    assert result["proof_ladder_state"] == "failed"


def test_revert_vnish_accepted_but_no_stock_is_unknown(monkeypatch):
    """firmware/remove accepted (200) but stock never observed → NOT a success.

    The VNish network revert is partial/brick-prone; a 200 is only acceptance.
    """
    async def _auth(ip, password="admin"):
        return "tok"

    async def _remove(ip, password="admin"):
        return True, "200 RebootAfter"

    async def _wait(ip, password, timeout_s, poll_interval_s):
        return None  # stock never observed (possible brick-loop)

    monkeypatch.setattr(install_command, "_wait_for_stock_bitmain", _wait)

    miner = Miner(ip="192.168.0.22")
    miner.firmware = FirmwareType.VNISH
    route = install_command._revert_route_for_firmware(FirmwareType.VNISH)
    payload = {"ip": miner.ip, "source_firmware": "vnish", "success": False}

    result = asyncio.run(
        install_command._revert_vnish_api(
            miner, payload, route, timeout_s=1.0, poll_interval_s=0,
            _auth_fn=_auth, _remove_fn=_remove,
        )
    )

    assert result["success"] is False
    assert result["revert_state"] == "unknown_after_uninstall"
    # Honest: must NOT claim rollback_committed.
    assert result["proof_ladder_state"] != "rollback_committed"
    # And must nudge toward the complete SD/USB recovery path.
    assert "SD/USB" in result["next_action"] or "recovery" in result["next_action"]


# ---------------------------------------------------------------------------
# 5. --auto-unlock classification + chained planning
# ---------------------------------------------------------------------------

def test_auto_unlock_classify():
    assert install_command._auto_unlock_classify(FirmwareType.BRAIINSOS) == "revert_then_install"
    assert install_command._auto_unlock_classify(FirmwareType.VNISH) == "revert_then_install"
    assert install_command._auto_unlock_classify(FirmwareType.LUXOS) == "revert_then_install"
    assert install_command._auto_unlock_classify(FirmwareType.STOCK_BITMAIN) == "install_direct"
    assert install_command._auto_unlock_classify(FirmwareType.DCENTOS) == "upgrade_in_place"


def test_auto_unlock_plan_row_for_braiinsos():
    miner = Miner(ip="10.0.0.30")
    miner.firmware = FirmwareType.BRAIINSOS
    miner.model = "Antminer S9"
    row = install_command._auto_unlock_plan_row(miner, dry_run=True)

    assert row["auto_unlock_classification"] == "revert_then_install"
    assert row["revert_route_id"] == "braiinsos-restore2factory-recovery"
    steps = row["chained_steps"]
    assert any("revert braiinsos -> stock Bitmain" in s for s in steps)
    assert any("wait for stock" in s for s in steps)
    assert any("DCENT_OS install" in s for s in steps)
    assert row["proof_ladder_state"] == "dry_run_ready"


def _auto_unlock_args(**overrides) -> argparse.Namespace:
    base = dict(
        firmware="rootfs.squashfs",
        password="",
        dry_run=True,
        auto_unlock=True,
        revert_to_stock=False,
        skip_confirm=False,
        revert_timeout=300,
        revert_poll_interval=0,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def test_auto_unlock_dry_run_emits_chained_plan(monkeypatch, capsys):
    async def _detect_one(m, password=None):
        m.firmware = FirmwareType.VNISH
        m.model = "Antminer S19j Pro"
        return m

    monkeypatch.setattr(install_command, "detect_firmware", _detect_one)

    miners = [Miner(ip="10.0.0.40")]
    signal = install_command._run_auto_unlock_revert_phase(
        _auto_unlock_args(),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=True,
    )
    assert signal == "emitted"

    out = json.loads(capsys.readouterr().out.strip())
    assert out["success"] is True
    assert out["mode"] == "auto-unlock-plan"
    assert out["state"] == "dry_run_ready"
    assert out["summary"]["proof_ladder_state"] == "dry_run_ready"
    assert out["summary"]["confirmation_state"] == "not_required_dry_run"
    assert out["summary"]["requires_revert"] is True
    plan = out["plans"][0]
    assert plan["auto_unlock_classification"] == "revert_then_install"
    assert plan["revert_route_id"] == "vnish-firmware-remove"


def test_auto_unlock_execute_without_yes_is_confirmation_required(monkeypatch, capsys):
    async def _detect_one(m, password=None):
        m.firmware = FirmwareType.BRAIINSOS
        m.model = "Antminer S9"
        return m

    async def _no_revert(*a, **kw):
        raise AssertionError("revert must NOT run without --yes")

    monkeypatch.setattr(install_command, "detect_firmware", _detect_one)
    monkeypatch.setattr(install_command, "_revert_to_stock_one", _no_revert)

    miners = [Miner(ip="10.0.0.41")]
    signal = install_command._run_auto_unlock_revert_phase(
        _auto_unlock_args(dry_run=False, yes=False),
        install_command.Console(),
        miners,
        fmt="json",
        password="",
        dry_run=False,
    )
    assert signal == "emitted"

    out = json.loads(capsys.readouterr().out.strip())
    assert out["success"] is False
    assert out["state"] == "confirmation_required"
    assert out["summary"]["confirmation_state"] == "required"
    assert out["summary"]["proof_ladder_state"] == "confirmation_required"


def test_auto_unlock_execute_reverts_then_proceeds(monkeypatch):
    """With --yes, a custom-fw target is reverted and (on success) kept in the
    install list so run() proceeds into the normal install flow."""
    reverted = {"count": 0}

    async def _detect_one(m, password=None):
        m.firmware = FirmwareType.VNISH
        return m

    async def _revert(miner, password, timeout_s=300.0, poll_interval_s=5.0, dry_run=False, accept_unvalidated_recovery=False):
        reverted["count"] += 1
        return {"ip": miner.ip, "success": True, "revert_state": "stock_observed",
                "detail": "ok"}

    monkeypatch.setattr(install_command, "detect_firmware", _detect_one)
    monkeypatch.setattr(install_command, "_revert_to_stock_one", _revert)

    miners = [Miner(ip="10.0.0.42")]
    signal = install_command._run_auto_unlock_revert_phase(
        _auto_unlock_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert reverted["count"] == 1
    # Reverted-OK target stays in the install list.
    assert [m.ip for m in miners] == ["10.0.0.42"]


def test_auto_unlock_execute_drops_failed_revert_target(monkeypatch):
    async def _detect_one(m, password=None):
        m.firmware = FirmwareType.VNISH
        return m

    async def _revert(miner, password, timeout_s=300.0, poll_interval_s=5.0, dry_run=False, accept_unvalidated_recovery=False):
        return {"ip": miner.ip, "success": False, "revert_state": "failed",
                "detail": "revert did not confirm stock"}

    monkeypatch.setattr(install_command, "detect_firmware", _detect_one)
    monkeypatch.setattr(install_command, "_revert_to_stock_one", _revert)

    miners = [Miner(ip="10.0.0.43")]
    signal = install_command._run_auto_unlock_revert_phase(
        _auto_unlock_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    # A custom-OS target whose revert did NOT confirm stock must be dropped so
    # DCENT_OS is never flashed over a still-custom unit.
    assert miners == []


def test_auto_unlock_execute_no_custom_targets_proceeds_directly(monkeypatch):
    async def _detect_one(m, password=None):
        m.firmware = FirmwareType.STOCK_BITMAIN
        return m

    async def _no_revert(*a, **kw):
        raise AssertionError("stock targets need no revert")

    monkeypatch.setattr(install_command, "detect_firmware", _detect_one)
    monkeypatch.setattr(install_command, "_revert_to_stock_one", _no_revert)

    miners = [Miner(ip="10.0.0.44")]
    signal = install_command._run_auto_unlock_revert_phase(
        _auto_unlock_args(dry_run=False, yes=True),
        install_command.Console(),
        miners,
        fmt="table",
        password="",
        dry_run=False,
    )
    assert signal == "proceed_install"
    assert [m.ip for m in miners] == ["10.0.0.44"]
