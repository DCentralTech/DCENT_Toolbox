"""Join explicit resume to the same phase2 mutation boundary as fresh install.

Remote observations and authenticated donor transport are explicit adapters;
the real source grammar, script identity and local-donor join execute. No
network, MTD or signature authority is substituted in a production surface.
"""
import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import installer, stock_installer as stock
from dcent_toolbox.core.nand_layout import S9_BRAIINS_EXPECTED_PARTITIONS
from dcent_toolbox.core.stage1_builder import InstallMethod
from dcent_toolbox.core.uboot_env import build_stock_transition_env, parse_uboot_env, build_uboot_env
from dcent_toolbox.core.miner import FirmwareType, Miner


class Carrier:
    def __init__(self, source_change=None, source_rc=0):
        self.values = parse_uboot_env(build_stock_transition_env("02:00:00:00:00:01"))[0]
        self.values["operator_unknown"] = "retain exactly = calibration"
        self.values.update(source_change or {})
        self.source_rc = source_rc
        self.commands, self.closed = [], False

    async def exec_command(self, command, timeout):
        self.commands.append(command)
        if command == "cat /proc/mtd 2>/dev/null":
            return 0, "dev: size erasesize name\n" + "".join(
                f'mtd{i}: {size:08x} 00020000 "{name}"\n'
                for i,(name,size) in enumerate(S9_BRAIINS_EXPECTED_PARTITIONS))
        if "fw_printenv -c /proc/self/fd/3" in command:
            return self.source_rc, "".join(f"{key}={value}\n" for key,value in sorted(self.values.items()))
        raise AssertionError("resume entry must not stage or mutate outside shared executor")

    async def upload_bytes(self, *args, **kwargs):
        raise AssertionError("resume entry must not upload before shared admitted executor")

    def close(self):
        self.closed = True


def payload():
    # Capacity admission is real; these transport-only payloads fit both UBI
    # volume bounds. Release verification remains outside this focused join.
    return SimpleNamespace(rootfs=b"TEST rootfs", kernel=b"TEST kernel")


def setup(monkeypatch, session, *, donor_fit_size=5888772):
    # Donor verification is outside this transport/source join test. The
    # synthetic bytes have exact profile sizes but no release authority.
    donor = SimpleNamespace(firmware={"boot.bin": b"B", "u-boot.img": b"U",
                           "system.bit.gz": b"F" * 164570, "fit.itb": b"R" * donor_fit_size})
    monkeypatch.setattr(stock, "resolve_package_path", lambda *a, **k: Path("TEST-DONOR"))
    monkeypatch.setattr(stock, "_extract_package", lambda p: donor)
    from dcent_toolbox.core.uboot_env import build_install_env, S9_FIRST_INSTALL_RECOVERY_FIT_SIZE, S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
    monkeypatch.setattr(stock, "build_install_env", lambda *a, **k: build_install_env(1,
        mac="02:00:00:00:00:01", recovery_fit_size=S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=S9_FIRST_INSTALL_RECOVERY_FIT_SHA256))
    monkeypatch.setattr(stock, "resolve_s9_nand_tool", lambda *a: b"TEST source-bound helper transport")
    async def connect(*args, **kwargs):
        return session
    monkeypatch.setattr(stock, "_connect_with_creds", connect)
    calls = []
    async def common(**kwargs):
        calls.append(kwargs)
        kwargs["session"].close()
        return stock.StockInstallResult(success=True, phase1_complete=True, phase2_complete=True)
    monkeypatch.setattr(stock, "_execute_carrier_phase2", common)
    return calls


def test_resume_joins_source_and_donor_then_transfers_to_shared_executor(monkeypatch):
    session = Carrier()
    calls = setup(monkeypatch, session)
    result = asyncio.run(stock.resume_stock_carrier_phase2("TEST-IP", "", payload()))
    assert result.success and len(calls) == 1
    assert session.closed
    assert calls[0]["session"] is session
    assert calls[0]["env_source"]["kernel_size"] == "0x59db04"
    assert calls[0]["mac"] == "02:00:00:00:00:01"
    assert all("ubiformat" not in command and "nandwrite" not in command for command in session.commands)


@pytest.mark.parametrize("change", [{"stage2_mtd": "10"}, {"bootcmd": "run foreign"}])
def test_foreign_or_still_armed_carrier_never_reaches_shared_mutation_executor(monkeypatch, change):
    session = Carrier(change)
    calls = setup(monkeypatch, session)
    result = asyncio.run(stock.resume_stock_carrier_phase2("TEST-IP", "", payload()))
    assert not result.success and calls == [] and session.closed


def test_locally_resolved_donor_must_match_observed_firstpart_source(monkeypatch):
    session = Carrier()
    calls = setup(monkeypatch, session, donor_fit_size=5888771)
    result = asyncio.run(stock.resume_stock_carrier_phase2("TEST-IP", "", payload()))
    assert not result.success and calls == [] and session.closed
    assert "donor differs" in result.error


def test_generic_stock_phase2_dispatch_uses_bound_resume_entry_not_generic_raw_writer(monkeypatch):
    miner = Miner(ip="TEST-IP", model="Antminer S9", firmware=FirmwareType.STOCK_BITMAIN)
    plan = installer.InstallPlan(
        miner=miner,
        method=InstallMethod.STOCK_PHASE2,
        board_family="am1",
        board_target="am1-s9",
        source_firmware="stock",
    )
    plan.planner_outcome = "supported"
    seen = []
    async def resume(**kwargs):
        seen.append(kwargs)
        return stock.StockInstallResult(success=True, phase1_complete=True, phase2_complete=True)
    async def forbidden(*a, **k):
        raise AssertionError("generic SSH/raw writer was reached")
    async def origin_ok(*a, **k):
        return ""
    monkeypatch.setattr(stock, "resume_stock_carrier_phase2", resume)
    monkeypatch.setattr(installer, "_try_ssh_connect", forbidden)
    monkeypatch.setattr(installer, "_origin_execution_error", origin_ok)
    package = object()  # No release authority; dispatcher adapter only.
    result = asyncio.run(installer.execute_install(miner, plan, package))
    assert result.success and len(seen) == 1
    assert seen[0]["dcentos_package"] is package
