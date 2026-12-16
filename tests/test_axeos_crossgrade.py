# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Offline tests for Experimental stock AxeOS crossgrade disclosure and dispatch.

Covers the WP-27 Toolbox TUI surfaces (`axe-ota`, `ota-update`, `AxeInstallWizard`)
with mocked device identity and transport boundaries so zero network or hardware
calls ever occur.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.tui.tools.wrappers import axe as axe_mod
from dcent_toolbox.tui.tools.wrappers import bitaxe as bitaxe_mod
from dcent_toolbox.tui.widgets.axe_wizard import AxeInstallWizard


STOCK_AXEOS_INFO: dict[str, Any] = {
    "ASICModel": "BM1370",
    "boardVersion": "601",
    "version": "v2.15.1",
    "axeOSVersion": "v2.15.1",
    "idfVersion": "v5.3.1",
    "stratumURL": "pool.owner.invalid",
}

SAME_FIRMWARE_DCENTAXE_INFO: dict[str, Any] = {
    "ASICModel": "BM1370",
    "boardVersion": "601",
    "firmware": "DCENT_axe",
    "version": "DCENT_axe v0.3.9",
    "stratumURL": "pool.owner.invalid",
}


def _write_signed_dcentaxe_bundle(
    tmp_path: Path,
    *,
    board_target: str = "bitaxe-gamma",
    device_model: str = "gamma",
) -> tuple[Path, Path, Path, str]:
    factory = tmp_path / f"dcentaxe-{board_target}-0.3.0-factory.bin"
    update = tmp_path / f"dcentaxe-{board_target}-0.3.0-update.bin"
    manifest = tmp_path / f"dcentaxe-{board_target}-0.3.0-manifest.json"
    bootloader = b"\xE9\x01" + b"B" * 4094
    partition_table = b"P" * 3072
    ota_data = b"O" * 8192
    update_bytes = b"\xE9\x01" + b"U" * 65534
    factory_bytes = bytearray(b"\xff" * (0x20000 + len(update_bytes)))
    slices = {
        "bootloader": (0x0, bootloader),
        "partition-table": (0x8000, partition_table),
        "ota-data-initial": (0xF000, ota_data),
        "update": (0x20000, update_bytes),
    }
    for offset, data in slices.values():
        factory_bytes[offset : offset + len(data)] = data
    factory.write_bytes(factory_bytes)
    update.write_bytes(update_bytes)
    factory_sha = hashlib.sha256(factory.read_bytes()).hexdigest()
    update_sha = hashlib.sha256(update.read_bytes()).hexdigest()
    private_key = Ed25519PrivateKey.generate()
    public_hex = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    ota_message = (
        "schema=2\n"
        f"board_target={board_target}\n"
        f"device_model={device_model.lower()}\n"
        "version=0.3.0\n"
        f"size={len(update_bytes)}\n"
        f"sha256={update_sha}\n"
    ).encode("ascii")
    bundle_message = (
        "schema=2\n"
        f"board_target={board_target}\n"
        f"device_model={device_model.lower()}\n"
        "version=0.3.0\n"
        f"update_size={len(update_bytes)}\n"
        f"update_sha256={update_sha}\n"
        f"factory_size={len(factory_bytes)}\n"
        f"factory_sha256={factory_sha}\n"
    ).encode("ascii")
    payload = {
        "schema": 1,
        "product": "DCENT_axe",
        "family": "bitaxe",
        "packageType": "esp32-factory-and-ota-bundle",
        "boardTarget": board_target,
        "deviceModel": device_model,
        "version": "0.3.0",
        "ota": {"appPartition": "ota_0", "slotSize": 3145728, "updateFitsSlot": True},
        "factorySha256": factory_sha,
        "factoryFlashMap": [
            {
                "name": name,
                "offset": offset,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
            for name, (offset, data) in slices.items()
        ],
        "payloads": [
            {"name": "factory", "path": factory.name, "size": factory.stat().st_size, "sha256": factory_sha},
            {"name": "update", "path": update.name, "size": update.stat().st_size, "sha256": update_sha},
            {"name": "manifest", "path": manifest.name},
        ],
        "signatureAlgorithm": "ed25519",
        "otaSignatureAlgorithm": "ed25519",
        "keyId": "test-key",
        "otaKeyId": "test-key",
        "signature": private_key.sign(bundle_message).hex(),
        "otaSignature": private_key.sign(ota_message).hex(),
    }
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    return factory, update, manifest, public_hex


def test_axeos_crossgrade_disclosure_and_acknowledged_dispatch(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Stock AxeOS crossgrade discloses Experimental warning, blocks unacknowledged
    writes (0 mocked uploads), dispatches once after explicit acknowledgement (1
    mocked upload), keeps same-firmware DCENT_axe updates undemoted, and preserves
    signed-manifest verification independently.
    """
    from dcent_toolbox.transport import http as http_module
    from dcent_toolbox.transport import ota as ota_module

    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)

    # 1. Origin classifier must distinguish stock AxeOS, DCENT_axe, and unknown
    #    without inferring origin from generic AxeOS-compatible fields alone.
    assert axe_mod.detect_axeos_crossgrade_origin(STOCK_AXEOS_INFO) == "stock_axeos"
    assert axe_mod.detect_axeos_crossgrade_origin(SAME_FIRMWARE_DCENTAXE_INFO) == "dcentaxe"
    assert axe_mod.detect_axeos_crossgrade_origin({"stratumURL": "pool.invalid"}) == "unknown"
    assert axe_mod.detect_axeos_crossgrade_origin(None) == "unknown"

    upload_calls: list[tuple[str, Path]] = []

    class _Upload:
        state = ota_module.OTA_UPLOAD_ACCEPTED
        message = "upload accepted"
        http_status = 200

    class _Reboot:
        state = ota_module.REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD
        message = "online"
        version = "0.3.0"
        model = "BM1370"

    async def fake_http_get(url: str, timeout: float = 5.0, headers=None):
        return dict(STOCK_AXEOS_INFO)

    async def fake_upload(ip, firmware_path, password=None, timeout=120, on_progress=None, **_kw):
        upload_calls.append((ip, Path(firmware_path)))
        return _Upload()

    async def fake_wait(ip, timeout=60, on_progress=None):
        return _Reboot()

    monkeypatch.setattr(http_module, "http_get_json", fake_http_get)
    monkeypatch.setattr(ota_module, "ota_update_detailed", fake_upload)
    monkeypatch.setattr(ota_module, "wait_for_reboot_detailed", fake_wait)

    # 2. Plan mode inspects stock AxeOS device with zero writes and surfaces
    #    Experimental maturity, risk_warning, and risk_acknowledged=False.
    plan = asyncio.run(
        axe_mod._run_axe_ota(
            targets=["192.168.1.42"],
            args={"firmware": str(fw), "wait": True},
            plan_only=True,
            on_log=None,
        )
    )
    assert plan.ok is True
    assert plan.proof_ladder_state == "dry_run_ready"
    assert len(upload_calls) == 0
    plan_row = plan.rows[0]
    assert plan_row["crossgrade_origin"] == "stock_axeos"
    assert plan_row["crossgrade_maturity"] == "Experimental"
    assert plan_row["risk_acknowledged"] is False
    assert isinstance(plan_row["risk_warning"], dict)
    assert "Experimental" in plan.rows[0]["risk_warning"]["unproven"][0]

    # 3. Direct axe-ota execute WITHOUT accept_risk makes ZERO mocked uploads.
    blocked = asyncio.run(
        axe_mod._run_axe_ota(
            targets=["192.168.1.42"],
            args={
                "firmware": str(fw),
                "wait": True,
                "crossgrade_origin": "stock_axeos",
            },
            plan_only=False,
            on_log=None,
        )
    )
    assert blocked.ok is False
    assert blocked.proof_ladder_state == "failed_before_upload"
    assert len(upload_calls) == 0
    assert blocked.rows[0]["crossgrade_maturity"] == "Experimental"
    assert blocked.rows[0]["risk_acknowledged"] is False
    assert isinstance(blocked.rows[0]["risk_warning"], dict)

    # 4. Direct axe-ota execute WITH accept_risk=True makes ONE mocked upload
    #    and carries risk_acknowledged=True + proof ladder state.
    acked = asyncio.run(
        axe_mod._run_axe_ota(
            targets=["192.168.1.42"],
            args={
                "firmware": str(fw),
                "wait": True,
                "expected_version": "0.3.0",
                "crossgrade_origin": "stock_axeos",
                "accept_risk": True,
            },
            plan_only=False,
            on_log=None,
        )
    )
    assert acked.ok is True
    assert acked.proof_ladder_state == "expected_version_observed"
    assert len(upload_calls) == 1
    assert acked.rows[0]["crossgrade_maturity"] == "Experimental"
    assert acked.rows[0]["risk_acknowledged"] is True
    assert acked.rows[0]["risk_warning"]["acknowledged"] is True

    # 5. Same-firmware DCENT_axe update is NOT demoted and needs no crossgrade ack.
    upload_calls.clear()
    same_fw = asyncio.run(
        axe_mod._run_axe_ota(
            targets=["192.168.1.42"],
            args={
                "firmware": str(fw),
                "wait": True,
                "target_info": dict(SAME_FIRMWARE_DCENTAXE_INFO),
            },
            plan_only=False,
            on_log=None,
        )
    )
    assert same_fw.ok is True
    assert len(upload_calls) == 1
    assert "crossgrade_maturity" not in same_fw.rows[0]

    # 6. Signed-manifest verification control: accept_risk=True NEVER waives an
    #    unsigned/mismatched firmware manifest (0 uploads).
    upload_calls.clear()
    unsigned_fw = tmp_path / "unsigned-update.bin"
    unsigned_fw.write_bytes(b"\xE9\x01" + b"X" * 4096)
    bad_sig = asyncio.run(
        axe_mod._run_axe_ota(
            targets=["192.168.1.42"],
            args={
                "firmware": str(unsigned_fw),
                "crossgrade_origin": "stock_axeos",
                "accept_risk": True,
            },
            plan_only=False,
            on_log=None,
        )
    )
    assert bad_sig.ok is False
    assert bad_sig.proof_ladder_state == "failed_before_upload"
    assert len(upload_calls) == 0

    # 7. Alternative TUI wrapper (bitaxe.py `ota-update`) blocks unacknowledged
    #    stock crossgrade before invoking cli_ota.run_update, and forwards
    #    accept_risk=True once acknowledged.
    cli_calls: list[Any] = []

    async def fake_call_cli(fn, ns, on_log=None):
        cli_calls.append(ns)
        return json.dumps(
            {
                "rows": [
                    {
                        "ip": "192.168.1.42",
                        "ota_state": "expected_version_observed",
                        "success": True,
                    }
                ]
            }
        )

    monkeypatch.setattr(bitaxe_mod, "call_cli_handler", fake_call_cli)
    bitaxe_blocked = asyncio.run(
        bitaxe_mod._run_ota_update(
            targets=["192.168.1.42"],
            args={
                "firmware": str(fw),
                "yes": True,
                "crossgrade_origin": "stock_axeos",
            },
            plan_only=False,
            on_log=None,
        )
    )
    assert bitaxe_blocked.ok is False
    assert len(cli_calls) == 0
    assert bitaxe_blocked.rows[0]["crossgrade_maturity"] == "Experimental"
    assert bitaxe_blocked.rows[0]["risk_acknowledged"] is False

    bitaxe_acked = asyncio.run(
        bitaxe_mod._run_ota_update(
            targets=["192.168.1.42"],
            args={
                "firmware": str(fw),
                "yes": True,
                "crossgrade_origin": "stock_axeos",
                "accept_risk": True,
            },
            plan_only=False,
            on_log=None,
        )
    )
    assert bitaxe_acked.ok is True
    assert len(cli_calls) == 1
    assert cli_calls[0].accept_risk is True
    assert bitaxe_acked.rows[0]["risk_acknowledged"] is True

    # 8. AxeInstallWizard carries crossgrade origin + explicit accept_risk only
    #    after acknowledgement, without conflating DS4432U electrical risk.
    wizard = AxeInstallWizard()
    wizard._mode = "ota"
    wizard._target_ip = "192.168.1.42"
    wizard._firmware_path = str(fw)
    wizard._crossgrade_origin = "stock_axeos"
    wizard._crossgrade_risk_accepted = False
    tool, inv_args, inv_targets = wizard._build_invocation()
    assert tool == "axe-ota"
    assert inv_targets == ["192.168.1.42"]
    assert inv_args["crossgrade_origin"] == "stock_axeos"
    assert "accept_risk" not in inv_args

    wizard._crossgrade_risk_accepted = True
    _tool2, inv_args2, _targets2 = wizard._build_invocation()
    assert inv_args2["accept_risk"] is True
    assert "accept_ds4432u_risk" not in inv_args2
