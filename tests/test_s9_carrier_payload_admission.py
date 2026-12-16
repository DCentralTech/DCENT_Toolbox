"""Refuse an unusable fixed-slot payload before phase1 or resume contact."""
import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import stock_installer as stock


@pytest.mark.parametrize("route", ["fresh", "resume"])
@pytest.mark.parametrize("root_size,kernel_size", [(0, 1), (20 * 1024**2 + 1, 1),
                                                 (1, 8 * 1024**2 + 1)])
def test_bad_payload_cannot_begin_boot_chain_or_contact_carrier(monkeypatch, route, root_size, kernel_size):
    donor = SimpleNamespace(firmware={"boot.bin": b"B", "u-boot.img": b"U",
                                    "system.bit.gz": b"F", "fit.itb": b"R"})
    monkeypatch.setattr(stock, "resolve_package_path", lambda *a, **k: Path("TEST donor"))
    monkeypatch.setattr(stock, "_extract_package", lambda p: donor)
    async def forbidden(*args, **kwargs):
        raise AssertionError("bad payload reached SSH")
    monkeypatch.setattr(stock, "_connect_with_creds", forbidden)
    def forbidden_helper(*args, **kwargs):
        raise AssertionError("bad payload reached helper transport")
    monkeypatch.setattr(stock, "resolve_s9_nand_tool", forbidden_helper)
    package = SimpleNamespace(rootfs=b"R" * root_size, kernel=b"K" * kernel_size,
                              manifest=SimpleNamespace(version="TEST", model="S9"))
    execute = stock.install_stock_to_dcentos if route == "fresh" else stock.resume_stock_carrier_phase2
    result = asyncio.run(execute("192.0.2.1", "", package, braiins_package_path="TEST donor"))
    assert not result.success and not result.phase1_complete and not result.phase2_complete
    assert "requires 1.." in result.error


def test_exact_nominal_payload_capacities_are_supported():
    package = SimpleNamespace(rootfs=b"R" * (20 * 1024**2), kernel=b"K" * (8 * 1024**2))
    stock._require_carrier_payload_capacity(package, SimpleNamespace(firmware={}))


def test_missing_kernel_uses_the_bounded_authenticated_donor_fit():
    donor = SimpleNamespace(firmware={"fit.itb": b"R" * 5888772})
    stock._require_carrier_payload_capacity(SimpleNamespace(rootfs=b"R", kernel=None), donor)
