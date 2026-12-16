"""Phase 1E (2026-05-15) — Ed25519 planner enforcement tests.

`InstallPackage._verify_signature()` already returns
`signed`/`unsigned`/`invalid`/`unverifiable`. Phase 1E wires the
planner to refuse a plan unless the package is signed or the operator combines
`--accept-unsigned-package-lab-only` with the exact verified unsigned-lab/v1
contract.

These tests verify:
  1. Signed package → plan proceeds normally.
  2. Unsigned package → plan blocked (blocker added).
  3. Invalid signature → plan blocked.
  4. Exact unsigned-lab/v1 + accept flag → plan proceeds.
  5. Legacy unsigned and invalid packages remain blocked with the flag.
  6. `unverifiable` → plan blocked by default for destructive plans.
  7. `unverifiable` remains blocked with the flag.
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import create_install_plan
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.miner import Miner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeSSHSession:
    user = "root"
    password = "root"
    is_connected = True

    def __init__(self, output: str, exit_code: int = 0):
        self.output = output
        self.exit_code = exit_code

    async def upload_bytes(self, data: bytes, remote_path: str, mode: int = 0o644):
        pass

    async def exec_command(self, cmd: str, timeout: float = 30.0):
        return self.exit_code, self.output

    def close(self):
        pass


def _gather_output() -> str:
    lines = [
        "KERNEL_VER=4.4.0-xilinx",
        "HOSTNAME=miner",
        "ARCH=armv7l",
        "MAC=aa:bb:cc:dd:ee:ff",
        "FW_TYPE=braiinsos",
        "FW_VER=22.08.1-plus",
        "SOC=zynq",
        "UIO_COUNT=14",
        "MTD_COUNT=11",
        "HAS_UBI=yes",
        "HAS_FLASH_ERASE=yes",
        "HAS_NANDWRITE=yes",
        "HAS_UBIUPDATEVOL=yes",
        "HAS_UBIFORMAT=yes",
        "HAS_NANDDUMP=yes",
        "HAS_SHA256SUM=yes",
        "TMP_FREE_KB=180000",
        "RAM_MB=512",
        "NAND_BLOCK0=ok",
        "HWID=am1-s9",
        "MODEL=Antminer S9",
        "GATHER_DONE",
    ]
    return "\n".join(lines) + "\n"


def _make_package(
    signature_status: str,
    *,
    exact_unsigned_lab: bool = False,
) -> InstallPackage:
    """Build an InstallPackage whose `signature_status` is the given value
    by monkey-patching the property (cleaner than wiring real Ed25519
    payloads through the manifest)."""
    # Use a valid squashfs magic so InstallPackage.validate() doesn't
    # complain about rootfs shape on the dispatcher side.
    SQUASHFS_MAGIC = b"hsqs"
    manifest = PackageManifest(version="dev")
    if exact_unsigned_lab:
        manifest = PackageManifest(
            schema=1,
            manifest_profile="dcentos.sysupgrade-unsigned-lab/v1",
            product="DCENT_OS",
            version="dev-lab",
            status="lab_unsigned",
            package_type="sysupgrade",
            maturity="experimental",
            installable=True,
            board="am1-s9",
            board_target="am1-s9",
        )
    pkg = InstallPackage(
        rootfs=SQUASHFS_MAGIC + b"\x00" * 16,
        manifest=manifest,
        unsigned_lab_contract_validated=exact_unsigned_lab,
    )

    # signature_status is a property — install a property override on the
    # instance via a subclass dict. The easiest path is to set an attribute
    # using `object.__setattr__` since dataclass instances expose __dict__.
    object.__setattr__(pkg, "_test_signature_status", signature_status)

    return pkg


@pytest.fixture
def patched_signature_status(monkeypatch):
    """Replace InstallPackage.signature_status with the per-instance value."""
    def fake_property(self):
        return getattr(self, "_test_signature_status", "signed")

    monkeypatch.setattr(
        InstallPackage,
        "signature_status",
        property(fake_property),
    )
    yield


# ---------------------------------------------------------------------------
# Planner gate behavior
# ---------------------------------------------------------------------------


def _plan_with_package(monkeypatch, package, accept_unsigned: bool = False):
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    return asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.97"),
            package=package,
            accept_unsigned_package_lab_only=accept_unsigned,
        )
    )


def test_signed_package_does_not_add_blocker(monkeypatch, patched_signature_status):
    package = _make_package("signed")
    plan = _plan_with_package(monkeypatch, package)
    blocker_strs = " ".join(plan.blockers)
    assert "unsigned" not in blocker_strs.lower()
    assert "INVALID" not in blocker_strs


def test_unsigned_package_blocks_plan(monkeypatch, patched_signature_status):
    package = _make_package("unsigned")
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=False)
    assert any("unsigned" in b.lower() for b in plan.blockers)
    assert any("package_signature:unsigned" in e for e in plan.planner_evidence)


def test_invalid_package_blocks_plan(monkeypatch, patched_signature_status):
    package = _make_package("invalid")
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=False)
    assert any("INVALID" in b for b in plan.blockers)
    assert any("package_signature:invalid" in e for e in plan.planner_evidence)


def test_unsigned_package_accepted_with_lab_flag(monkeypatch, patched_signature_status):
    package = _make_package("unsigned", exact_unsigned_lab=True)
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=True)
    # No signature-related blocker.
    assert not any("unsigned" in b.lower() for b in plan.blockers)
    assert not any("INVALID" in b for b in plan.blockers)


def test_legacy_unsigned_package_remains_blocked_with_lab_flag(
    monkeypatch,
    patched_signature_status,
):
    package = _make_package("unsigned")
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=True)
    assert any("cannot use the lab override" in b for b in plan.blockers)


def test_invalid_package_remains_blocked_with_lab_flag(monkeypatch, patched_signature_status):
    package = _make_package("invalid")
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=True)
    assert any("INVALID" in b for b in plan.blockers)
    assert any("never authorizes" in b for b in plan.blockers)


def test_unverifiable_package_blocks_plan(monkeypatch, patched_signature_status):
    """`unverifiable` is not production-safe for destructive installs."""
    package = _make_package("unverifiable")
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=False)
    assert any("unverifiable" in b.lower() for b in plan.blockers)
    assert any("package_signature:unverifiable" in e for e in plan.planner_evidence)


def test_unverifiable_package_remains_blocked_with_lab_flag(
    monkeypatch,
    patched_signature_status,
):
    package = _make_package("unverifiable")
    plan = _plan_with_package(monkeypatch, package, accept_unsigned=True)
    assert any("unverifiable" in b.lower() for b in plan.blockers)
    assert any("never authorizes" in b for b in plan.blockers)


# ---------------------------------------------------------------------------
# Plumbing — accept_unsigned_package_lab_only kwarg flows from CLI to plan.
# ---------------------------------------------------------------------------


def test_create_install_plan_accept_unsigned_kwarg_records_on_plan(
    monkeypatch, patched_signature_status, tmp_path
):
    async def _ssh_open(ip: str, timeout: float = 3.0) -> bool:
        return True

    async def _session(ip: str, password: str = ""):
        return _FakeSSHSession(_gather_output())

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _session)

    plan = asyncio.run(
        create_install_plan(
            Miner(ip="203.0.113.97"),
            package=None,
            accept_unsigned_package_lab_only=True,
        )
    )
    assert getattr(plan, "_accept_unsigned_package_lab_only", False) is True
