# SPDX-License-Identifier: GPL-3.0-only
"""am1-s9 beta-journey leg (core): standing-backend composition, offline.

C2 follow-up lane (internal development notes
E2 Drop-1/S9 gap). Everything here runs against a simulated adapter and a
real Ed25519-signed sysupgrade package verified through the standing
admission — no sockets, no live miner:

* the full leg (enroll -> detect -> fetch -> install -> reconnect ->
  observe) with one journey_id and the plan-then-confirm install gate;
* unsigned / foreign-board / swapped packages refuse at fetch or install,
  before any contact;
* non-stock maps refuse at detect;
* the same-unit MAC invariant holds at reconnect AND observe (RedInstall F3);
* a failed standing transaction is reported honestly (install_failed), and
  the record keeps reboot_performed=true from the backend (honest difference
  from the AM2 leg).
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import tarfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import am1_s9_journey as leg
from dcent_toolbox.core.beta_journey import BetaJourneyError
from dcent_toolbox.core.install_package import InstallPackage

HOST = "192.0.2.20"
MAC = "02:00:00:00:00:09"

NATIVE_VERSION = "DCENT_OS 1.0.0-beta (am1-s9)\n"
NATIVE_STATE = {
    "board_target": "am1-s9", "platform": "am1",
    "dcentrald_started_unix": 1715760000,
    "stratum_handshake_complete_unix": 1715760015,
    "first_nonce_unix": 1715760045,
    "first_accepted_share_unix": 1715760095,
    "unique_chip_replies": 63, "chips_active": 63, "chains_active": 3,
}
NATIVE_S99 = json.dumps({
    "version": 2, "all_passed": True, "board_target": "am1-s9",
    "board_family": "zynq-bm1-am1", "platform": "am1",
    "timestamp": "2026-09-14T00:00:00Z",
    "checks": [{"id": f"V{i}", "passed": True, "detail": ""} for i in range(1, 15)],
})


# ── Real signed DCENT_OS sysupgrade package (standing authority contract) ────


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _payload(path: str, payload: bytes) -> dict:
    return {"path": path, "size": len(payload), "sha256": _sha(payload)}


def signed_am1_package(
    tmp_path: Path, monkeypatch, *, board: str = "am1-s9", name: str = "beta-test",
    set_pin: bool = True, install_mode: str = "",
) -> Path:
    """A real Ed25519-signed authority-v1 sysupgrade tar for the am1-s9 leg.

    Mirrors the standing package boundary (tests/authority_package_fixtures
    shape) but with REAL signature bytes and the release pin pointed at the
    fixture key, so ``InstallPackage.load`` + ``validate`` run for real.
    Pass ``set_pin=False`` for decoy packages that must NOT move the pin.

    ``install_mode`` (AM1-A Drop-1 route scoping) optionally adds the typed
    toolbox route contract to the signed manifest: ``first_install_only``
    emits the explicit self-update denial (update_command null) — the shape
    the packager seals when the rootfs exceeds the live-sysupgrade window.
    """
    authority = Ed25519PrivateKey.generate()
    public = authority.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if set_pin:
        monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    prefix = f"sysupgrade-{board}"
    rootfs = b"hsqs" + b"am1-s9 fixture rootfs" + b"\x00" * 48
    kernel = b"am1-s9-fixture-kernel"
    metadata = b"DCENT_OS am1-s9 fixture metadata\n"
    if install_mode == "first_install_only":
        toolbox = {
            "install_command": "dcent install <ip> -f DCENTOS_XIL1_S9_beta.tar",
            "update_command": None,
            "upload_endpoint": None,
            "board_target_header": None,
            "requires_inactive_slot": False,
            "install_mode": "first_install_only",
        }
    elif install_mode:
        toolbox = {
            "install_command": "dcent install <ip> -f DCENTOS_XIL1_S9_beta.tar",
            "update_command": "dcent install <ip> -f DCENTOS_XIL1_S9_beta.tar",
            "upload_endpoint": None,
            "board_target_header": None,
            "requires_inactive_slot": True,
            "install_mode": install_mode,
        }
    else:
        toolbox = None
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-authority/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": board,
        "board_target": board,
        "board_family": "am1",
        "version": "beta-test",
        "status": "release",
        "payloads": {
            "kernel": _payload(f"{prefix}/kernel", kernel),
            "rootfs": _payload(f"{prefix}/root", rootfs),
            "metadata": _payload(f"{prefix}/METADATA", metadata),
            "verification_key": _payload(f"{prefix}/release_ed25519.pub", public),
        },
    }
    if toolbox is not None:
        manifest["toolbox"] = toolbox
    manifest_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    members = [
        (f"{prefix}/MANIFEST.json", manifest_bytes),
        (f"{prefix}/kernel", kernel),
        (f"{prefix}/root", rootfs),
        (f"{prefix}/METADATA", metadata),
        (f"{prefix}/MANIFEST.sig", authority.sign(manifest_bytes)),
        (f"{prefix}/release_ed25519.pub", public),
    ]
    path = tmp_path / f"DCENTOS_XIL1_{board}_{name}.tar"
    with tarfile.open(path, "w") as archive:
        for name, payload in members:
            member = tarfile.TarInfo(name=name)
            member.size = len(payload)
            member.mtime = 0
            archive.addfile(member, io.BytesIO(payload))
    return path


def unsigned_am1_package(tmp_path: Path) -> Path:
    """An unsigned lab-shaped package: valid contract, no signature material."""
    prefix = "sysupgrade-am1-s9"
    rootfs = b"hsqs" + b"unsigned fixture rootfs"
    manifest = {
        "schema": 1,
        "manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1",
        "product": "DCENT_OS",
        "package_type": "sysupgrade",
        "installable": True,
        "artifact_maturity": "experimental",
        "board": "am1-s9",
        "board_target": "am1-s9",
        "board_family": "am1",
        "version": "lab-test",
        "status": "lab_unsigned",
        "maturity": "experimental",
        "payloads": {
            "kernel": _payload(f"{prefix}/kernel", b"lab-kernel"),
            "rootfs": _payload(f"{prefix}/root", rootfs),
            "metadata": _payload(f"{prefix}/METADATA", b"lab metadata\n"),
        },
    }
    members = [
        (f"{prefix}/MANIFEST.json", json.dumps(manifest, sort_keys=True).encode()),
        (f"{prefix}/kernel", b"lab-kernel"),
        (f"{prefix}/root", rootfs),
        (f"{prefix}/METADATA", b"lab metadata\n"),
    ]
    path = tmp_path / "DCENTOS_XIL1_am1-s9_lab.tar"
    with tarfile.open(path, "w") as archive:
        for name, payload in members:
            member = tarfile.TarInfo(name=name)
            member.size = len(payload)
            member.mtime = 0
            archive.addfile(member, io.BytesIO(payload))
    return path


# ── Simulated device adapter (counters for the consent-before-contact proof) ─


class FakeAm1S9Transport:
    """Stand-in for Am1S9Transport: same surface, no sockets."""

    target_host = HOST

    def __init__(self, *, phase: str = "stock", mac: str = MAC):
        self.phase = phase  # stock | native-booting | native
        self.mac = mac
        self.opens = 0
        self.read_calls: list[tuple[str, ...]] = []
        self.install_calls: list = []

    def _stock_files(self) -> dict[str, bytes]:
        return {
            "/usr/bin/ctrl_bd": b"XILINX\n",
            "/usr/bin/compile_time": b"compile time: 20260101\nBitmain S9\n",
            "/sys/class/net/eth0/address": self.mac.encode() + b"\n",
            "/proc/mtd": (
                "dev:    size   erasesize  name\n"
                "mtd0: 00400000 00020000 \"boot\"\n"
                "mtd1: 02000000 00020000 \"main\"\n"
                "mtd2: 04000000 00020000 \"setting\"\n"
            ).encode(),
        }

    def _native_files(self) -> dict[str, bytes]:
        return {
            "/sys/class/net/eth0/address": self.mac.encode() + b"\n",
            "/etc/dcentos-version": NATIVE_VERSION.encode(),
            "/var/lib/dcentrald/state.json": json.dumps(NATIVE_STATE).encode(),
            "/tmp/s99verify.json": NATIVE_S99.encode(),
        }

    def read_files(self, paths):
        self.opens += 1
        self.read_calls.append(tuple(paths))
        if self.phase == "stock":
            served = self._stock_files()
        elif self.phase == "native-booting":  # rebooted, runtime not up yet
            served = {
                "/sys/class/net/eth0/address": self.mac.encode() + b"\n",
                "/etc/dcentos-version": b"",
            }
        else:
            served = self._native_files()
        return {path: served.get(path) for path in paths}

    def run_install(self, package, braiins_package_path=None, on_progress=None):
        from types import SimpleNamespace

        self.opens += 1
        self.install_calls.append(package)
        self.phase = "native-booting"
        return SimpleNamespace(
            success=True,
            phase1_complete=True,
            phase2_complete=True,
            mac=self.mac,
            post_verify=f"{NATIVE_VERSION.strip()} (kernel 5.15.0-dcent)",
            discovered_ip="",
        )


# ── The full leg ─────────────────────────────────────────────────────────────


@pytest.fixture
def workspace(tmp_path):
    return tmp_path / "am1-journey"


def test_am1_s9_leg_end_to_end_one_journey_id(
    tmp_path, monkeypatch, workspace
):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(
        workspace=workspace, target="am1-s9", firmware=firmware
    )
    journey_id = record["journey_id"]
    assert record["family"] == "am1" and record["model_display"] == "Antminer S9"
    assert leg.family_of(record) == "am1"

    record = leg.step_detect_am1(record, device)
    assert record["steps"]["detect"]["mac"] == MAC
    assert record["steps"]["detect"]["mtd_count"] == 3
    assert device.opens == 1

    record = leg.step_fetch_am1(record)
    fetch = record["steps"]["fetch"]
    assert fetch["signature_status"] == "signed"
    assert fetch["board_target"] == "am1-s9"
    assert fetch["firmware_sha256"] == _sha(firmware.read_bytes())

    # Plan-then-confirm: unconfirmed install records the offline preflight
    # and refuses BEFORE any contact.
    with pytest.raises(BetaJourneyError) as pending:
        leg.step_install_am1(record)
    assert pending.value.mode == "confirmation_required"
    retained = leg.beta_journey.load_journey(workspace)
    assert retained["steps"]["install"]["state"] == "plan_ready"
    assert device.opens == 1  # fetch added no contact

    record = leg.step_install_am1(record, device, confirm=True)
    install = record["steps"]["install"]
    assert install["transaction"] == "stock_two_reboot_flow"
    assert install["phase1_complete"] and install["phase2_complete"]
    # Honest difference from the AM2 leg: the standing backend reboots.
    assert install["reboot_performed"] is True
    assert install["reboot_performed_by"] == "standing-stock-installer"
    assert device.install_calls and device.install_calls[0].signature_status == "signed"

    # The unit's first boot is still settling — reconnect refuses honestly
    # until the native runtime reports its version.
    with pytest.raises(BetaJourneyError) as booting:
        leg.step_reconnect_am1(record, device, confirm=True)
    assert booting.value.mode == "observe_not_native"

    device.phase = "native"
    record = leg.step_reconnect_am1(record, device, confirm=True)
    assert record["steps"]["reconnect"]["native_version_proof"].startswith("DCENT_OS")
    record = leg.step_observe_am1(record, device)
    observe = record["steps"]["observe"]
    assert observe["native_version"].startswith("DCENT_OS")
    assert observe["population"] == {"chains_active": 3, "unique_chip_replies": 63}
    assert observe["mining_proof_status"] == "proven"
    assert observe["shares_check"] == "pass"

    # One enrollment across every retained step.
    assert leg.beta_journey.load_journey(workspace)["journey_id"] == journey_id


def test_unconfirmed_install_requies_plan_then_confirm(tmp_path, monkeypatch, workspace):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, device)
    record = leg.step_fetch_am1(record)
    # A confirmed run without the recorded plan refuses (journey gate kept).
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_install_am1(record, device, confirm=True)
    assert refused.value.mode == "confirmation_required"


def test_first_install_only_contract_accepted_at_fetch(
    tmp_path, monkeypatch, workspace
):
    """AM1-A Drop-1 route scoping: the first-install leg ACCEPTS the typed
    self-update denial contract.

    A package whose rootfs exceeds the live-sysupgrade window is sealed with
    toolbox.install_mode=first_install_only (owner adjudication Option A,
    2026-09-15). This leg IS the first-install route, so the standing
    admission (load + validate + signed + board binding) must accept it and
    record the route contract — only update consumers refuse it (see
    tests/test_first_install_only_contract.py).
    """
    firmware = signed_am1_package(
        tmp_path, monkeypatch, name="first-install-only", install_mode="first_install_only"
    )
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, device)
    record = leg.step_fetch_am1(record)
    fetch = record["steps"]["fetch"]
    assert fetch["state"] == "ok"
    assert fetch["signature_status"] == "signed"
    assert fetch["toolbox_install_mode"] == "first_install_only"

    # The offline preflight plan also admits the contract (same loader).
    with pytest.raises(BetaJourneyError) as pending:
        leg.step_install_am1(record)
    assert pending.value.mode == "confirmation_required"
    plan = leg.beta_journey.load_journey(workspace)["steps"]["install"]
    assert plan["state"] == "plan_ready"

    # The default (legacy, no toolbox contract) fixture records "absent".
    firmware_dual = signed_am1_package(tmp_path, monkeypatch, name="dual-route")
    workspace2 = workspace.parent / "ws-dual"
    workspace2.mkdir(parents=True, exist_ok=True)
    record2 = leg.step_enroll_am1(
        workspace=workspace2, target="am1-s9", firmware=firmware_dual
    )
    record2 = leg.step_detect_am1(record2, device)
    record2 = leg.step_fetch_am1(record2)
    assert record2["steps"]["fetch"]["toolbox_install_mode"] == "absent"


def test_wrong_target_refuses_enrollment(workspace, tmp_path):
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_enroll_am1(
            workspace=workspace, target="am2-s19jpro-zynq", firmware=tmp_path / "x.tar"
        )
    assert refused.value.mode == "unknown_model"
    assert not (workspace / "beta-journey.json").exists()


def test_missing_firmware_refuses_enrollment(workspace):
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=None)
    assert refused.value.mode == "missing_input"
    assert "--firmware" in str(refused.value)


def test_non_stock_map_refuses_detect(tmp_path, monkeypatch, workspace):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    # 10-partition (already migrated) layout: the two-reboot installer refuses.
    device._stock_files = lambda: {
        "/usr/bin/ctrl_bd": b"XILINX\n",
        "/usr/bin/compile_time": b"compile time: 20260101\nBitmain S9\n",
        "/sys/class/net/eth0/address": MAC.encode() + b"\n",
        "/proc/mtd": ("dev:    size   erasesize  name\n" + "".join(
            f'mtd{i}: 00400000 00020000 "p{i}"\n' for i in range(10))).encode(),
    }
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_detect_am1(record, device)
    assert refused.value.mode == "detect_map_mismatch"


def test_unsigned_package_refused_at_fetch(tmp_path, workspace):
    firmware = unsigned_am1_package(tmp_path)
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, device)
    opens_after_detect = device.opens
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_fetch_am1(record)
    assert refused.value.mode == "capsule_stage_refused"
    assert "signed" in str(refused.value)
    assert device.opens == opens_after_detect  # no further contact


def test_foreign_board_package_refused_at_fetch(tmp_path, monkeypatch, workspace):
    firmware = signed_am1_package(tmp_path, monkeypatch, board="am2-s19jpro-zynq")
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, device)
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_fetch_am1(record)
    assert refused.value.mode == "capsule_foreign_board"


def test_swapped_firmware_after_fetch_refused_before_install(
    tmp_path, monkeypatch, workspace
):
    firmware = signed_am1_package(tmp_path, monkeypatch, name="first")
    other = signed_am1_package(tmp_path, monkeypatch, name="swapped", set_pin=False)
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, device)
    record = leg.step_fetch_am1(record)
    firmware.write_bytes(other.read_bytes())  # swapped after the recorded fetch
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_install_am1(record)
    assert refused.value.mode == "capsule_pin_mismatch"


def test_failed_standing_transaction_reports_install_failed(
    tmp_path, monkeypatch, workspace
):
    from types import SimpleNamespace

    firmware = signed_am1_package(tmp_path, monkeypatch)
    device = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, device)
    record = leg.step_fetch_am1(record)
    with pytest.raises(BetaJourneyError):
        leg.step_install_am1(record)

    def _fail(package, braiins_package_path=None, on_progress=None):
        device.opens += 1
        return SimpleNamespace(
            success=False,
            phase1_complete=True,
            phase2_complete=False,
            error="Phase 2 failed (exit 1)",
        )

    device.run_install = _fail
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_install_am1(record, device, confirm=True)
    assert refused.value.mode == "install_failed"
    assert "Phase 2 failed" in str(refused.value)


def test_reconnect_mac_mismatch_refuses_same_unit_rule(
    tmp_path, monkeypatch, workspace
):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    first = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, first)
    record = leg.step_fetch_am1(record)
    with pytest.raises(BetaJourneyError):
        leg.step_install_am1(record)
    record = leg.step_install_am1(record, first, confirm=True)
    # A DIFFERENT unit answers the address after the reboot (RedInstall F3):
    # the record must never absorb unit B's facts.
    other_unit = FakeAm1S9Transport(phase="native", mac="02:00:00:00:00:99")
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_reconnect_am1(record, other_unit, confirm=True)
    assert refused.value.mode == "mac_mismatch"
    assert "same miner" in refused.value.remedy


def test_observe_mac_mismatch_refuses_same_unit_rule(
    tmp_path, monkeypatch, workspace
):
    firmware = signed_am1_package(tmp_path, monkeypatch)
    first = FakeAm1S9Transport()
    record = leg.step_enroll_am1(workspace=workspace, target="am1-s9", firmware=firmware)
    record = leg.step_detect_am1(record, first)
    record = leg.step_fetch_am1(record)
    with pytest.raises(BetaJourneyError):
        leg.step_install_am1(record)
    record = leg.step_install_am1(record, first, confirm=True)
    device = FakeAm1S9Transport(phase="native")
    record = leg.step_reconnect_am1(record, device, confirm=True)
    other_unit = FakeAm1S9Transport(phase="native", mac="02:00:00:00:00:99")
    with pytest.raises(BetaJourneyError) as refused:
        leg.step_observe_am1(record, other_unit)
    assert refused.value.mode == "mac_mismatch"


def test_leg_module_has_no_network_uploader():
    """The leg composes the standing backend; it adds no uploader of its own."""
    import ast

    tree = ast.parse(Path(leg.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert imported <= {
        "__future__", "asyncio", "hashlib", "json", "pathlib", "re", "uuid",
        "dcent_toolbox",
    }, imported
