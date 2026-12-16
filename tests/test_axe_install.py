"""Tests for the DCENT_axe install wrappers (``axe-flash-usb`` + ``axe-ota``).

Covers RALPH wave 9F/9G/9H/9I proof-ladder vocabulary, esptool subprocess
safety (no ``shell=True``), port discovery filter, OTA upload/verify flow
states, and plan-mode invariants.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.transport import esptool_flash
from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.tools.wrappers import axe as axe_mod
from dcent_toolbox.tui.tools.wave4_axe_registry import (
    AXE_ENTRIES,
    _WIZARD_ENTRY,
    _INSTALL_DCENTAXE_WIZARD_SPEC,
)


# The axe entries live in a separate file (wave4_axe_registry) so the
# integrator can splice them into the main dispatcher. Until that
# splice lands, the tool bridge's ``run_tool`` doesn't know about them.
# Build a local name -> handler lookup so tests still exercise the
# tools via the same async signature the bridge would use.
_AXE_LOOKUP = {entry.spec.name: entry for entry in AXE_ENTRIES}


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


async def run_tool(
    name: str,
    targets,
    args,
    *,
    plan_only: bool = False,
    on_log=None,
):
    """Local stand-in for the future-registered bridge dispatcher.

    Mirrors the public contract of
    :func:`dcent_toolbox.tui.tools.run_tool` so the tests stay close to
    the production call path: missing names raise KeyError, exceptions
    surface as ``ok=False`` ToolResults, and ``plan_only`` is forwarded
    verbatim.
    """
    entry = _AXE_LOOKUP.get(name)
    if entry is None:
        raise KeyError(f"unknown tool: {name!r}")
    try:
        return await entry.handler(
            targets=list(targets or []),
            args=dict(args or {}),
            plan_only=plan_only,
            on_log=on_log,
        )
    except Exception as exc:  # pragma: no cover - safety net
        return ToolResult(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary=f"{name} crashed: {exc}",
            rows=[],
            raw_output="",
            error=str(exc),
            device_contact="none",
            targets=list(targets or []),
        )


# ---------------------------------------------------------------------------
# Port discovery
# ---------------------------------------------------------------------------


class _FakePortInfo:
    def __init__(self, device, vid, pid, description="", serial_number=""):
        self.device = device
        self.vid = vid
        self.pid = pid
        self.description = description
        self.serial_number = serial_number


def test_discover_esp_ports_filters_known_vid_pid(monkeypatch):
    # pyserial ships with the optional [axe]/[esp] extra, not with [dev].
    # The companion test_discover_esp_ports_handles_missing_pyserial covers
    # the absent path; this one needs the real module to monkeypatch comports.
    pytest.importorskip("serial.tools.list_ports")
    fake_ports = [
        _FakePortInfo("COM3", 0x303A, 0x1001, "ESP32-S3 native USB"),  # keep
        _FakePortInfo("COM4", 0x10C4, 0xEA60, "CP2102"),  # keep
        _FakePortInfo("COM5", 0x1A86, 0x7523, "CH340"),  # keep
        _FakePortInfo("COM6", 0xDEAD, 0xBEEF, "unrelated"),  # drop
        _FakePortInfo("COM7", None, None, "no vid/pid"),  # drop
    ]
    import serial.tools.list_ports as lp

    monkeypatch.setattr(lp, "comports", lambda: iter(fake_ports))
    ports = axe_mod.discover_esp_ports()
    devices = [p["port"] for p in ports]
    assert "COM3" in devices
    assert "COM4" in devices
    assert "COM5" in devices
    assert "COM6" not in devices
    assert "COM7" not in devices
    by_dev = {p["port"]: p for p in ports}
    assert by_dev["COM3"]["vid"] == "0x303A"
    assert by_dev["COM3"]["pid"] == "0x1001"


def test_discover_esp_ports_handles_missing_pyserial(monkeypatch):
    """If pyserial isn't available, return empty list (don't crash)."""
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith("serial"):
            raise ImportError("simulated missing pyserial")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    # Reload module under the import patch by calling the function directly.
    assert axe_mod.discover_esp_ports() == []


# ---------------------------------------------------------------------------
# axe-flash-usb plan mode — must NEVER open the serial port
# ---------------------------------------------------------------------------


def test_axe_flash_usb_plan_mode_does_not_spawn_subprocess(monkeypatch, tmp_path):
    fw, _update, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)

    spawned: list[Any] = []

    async def fake_exec(*args, **kwargs):
        spawned.append(args)
        raise AssertionError("subprocess must NOT be spawned in plan mode")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    log: list[str] = []
    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {
                "port": "COM6",
                "firmware": str(fw),
                "baud": 921600,
                "chip": "esp32s3",
            },
            plan_only=True,
            on_log=log.append,
        )
    )
    assert isinstance(result, ToolResult)
    assert result.ok is True
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"
    assert spawned == []
    assert any("dry-run" in line for line in log)
    assert any("COM6" in line for line in log)


def test_axe_flash_usb_plan_mode_marks_missing_firmware_as_failure(tmp_path):
    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {
                "port": "COM6",
                "firmware": str(tmp_path / "does_not_exist.bin"),
            },
            plan_only=True,
        )
    )
    assert result.proof_ladder_state == "dry_run_ready"
    # ok=False because firmware doesn't exist, but plan still describes.
    assert result.ok is False
    assert result.error == "firmware path does not exist"


def test_axe_flash_usb_plan_mode_rejects_dcentaxe_update_payload(tmp_path):
    fw = tmp_path / "dcentaxe-bitaxe-gamma-0.3.0-update.bin"
    fw.write_bytes(b"\xE9" + b"\x00" * 65535)

    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {
                "port": "COM6",
                "firmware": str(fw),
            },
            plan_only=True,
        )
    )

    assert result.ok is False
    assert result.proof_ladder_state == "failed_before_upload"
    assert "Refusing USB serial flash of an OTA update image" in result.error


def test_axe_flash_usb_plan_mode_requires_factory_manifest(tmp_path):
    fw = tmp_path / "dcentaxe-bitaxe-gamma-0.3.0-factory.bin"
    fw.write_bytes(b"\xE9" + b"\x00" * 65535)

    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {
                "port": "COM6",
                "firmware": str(fw),
            },
            plan_only=True,
        )
    )

    assert result.ok is False
    assert result.proof_ladder_state == "failed_before_upload"
    assert "requires companion signed manifest" in result.error


# ---------------------------------------------------------------------------
# axe-flash-usb execute — esptool invocation safety
# ---------------------------------------------------------------------------


class _FakeProc:
    def __init__(self, lines, returncode=0):
        self._output = "\n".join(lines).encode()
        self.stdout = _FakeStdout(lines)
        self.returncode = returncode

    async def wait(self):
        return None

    async def communicate(self):
        return self._output, None


class _FakeStdout:
    def __init__(self, lines):
        self._lines = [line.encode() + b"\n" for line in lines] + [b""]

    async def readline(self):
        return self._lines.pop(0)


def test_axe_flash_usb_execute_invokes_esptool_without_shell(monkeypatch, tmp_path):
    fw, _update, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    seen: list[dict[str, Any]] = []

    async def fake_exec(*args, **kwargs):
        selected = Path(args[-1])
        assert selected.name == fw.name and selected.read_bytes() == fw.read_bytes()
        seen.append({"args": args, "kwargs": kwargs})
        return _FakeProc(["Writing at 0x0... (100 %)", "Hash of data verified."])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(esptool_flash, "_has_espflash", lambda: False)
    monkeypatch.setattr(esptool_flash.sys, "executable", "fake-py")

    log: list[str] = []
    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {
                "port": "COM6",
                "firmware": str(fw),
                "baud": 921600,
                "chip": "esp32s3",
                "erase": False,
            },
            plan_only=False,
            on_log=log.append,
        )
    )
    assert result.ok is True
    assert result.proof_ladder_state == "completed"
    assert result.proof_scope == "image_written"
    # RALPH 9I/9J verbatim phrasing must surface in the summary.
    assert (
        "image written by the local serial tool only" in result.summary
    )
    assert "boot" in result.summary and "mining proof remain pending" in result.summary

    # Verify subprocess invocation — no shell, exec form, correct args.
    assert len(seen) == 1
    call = seen[0]
    assert call["kwargs"].get("stdout") == asyncio.subprocess.PIPE
    # shell=True must NEVER be present.
    assert "shell" not in call["kwargs"] or call["kwargs"]["shell"] is False
    argv = list(call["args"])
    assert argv[0] == "fake-py"
    assert "-m" in argv and "esptool" in argv
    assert "--chip" in argv and "esp32s3" in argv
    assert "--port" in argv and "COM6" in argv
    assert "--baud" in argv and "921600" in argv
    assert "write_flash" in argv
    assert "0x0" in argv
    snapshot = Path(argv[-1])
    assert snapshot != fw and snapshot.name == fw.name and not snapshot.exists()


def test_axe_flash_usb_execute_failure_maps_to_failed_state(monkeypatch, tmp_path):
    fw, _update, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)

    async def fake_exec(*args, **kwargs):
        return _FakeProc(["esptool error"], returncode=2)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(esptool_flash, "_has_espflash", lambda: False)
    monkeypatch.setattr(esptool_flash.sys, "executable", "fake-py")

    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {"port": "COM9", "firmware": str(fw)},
            plan_only=False,
        )
    )
    assert result.ok is False
    assert result.proof_ladder_state == "failed_before_upload"
    assert result.proof_scope == "not_target_contacted"


def test_axe_flash_usb_execute_erase_runs_first(monkeypatch, tmp_path):
    fw, _update, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    calls: list[list[str]] = []

    async def fake_exec(*args, **kwargs):
        calls.append(list(args))
        return _FakeProc(["ok"])

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    monkeypatch.setattr(esptool_flash, "_has_espflash", lambda: False)
    monkeypatch.setattr(esptool_flash.sys, "executable", "fake-py")

    result = asyncio.run(
        run_tool(
            "axe-flash-usb",
            [],
            {"port": "COM3", "firmware": str(fw), "erase": True},
            plan_only=False,
        )
    )
    assert result.ok is True
    assert len(calls) == 2
    assert "erase_flash" in calls[0]
    assert "write_flash" in calls[1]


# ---------------------------------------------------------------------------
# axe-ota plan mode — HEAD/GET only, never POST
# ---------------------------------------------------------------------------


def test_axe_ota_plan_mode_only_probes_info(monkeypatch, tmp_path):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)

    seen_urls: list[str] = []

    async def fake_get_json(url, **kwargs):
        seen_urls.append(url)
        return {"ASICModel": "BM1366", "version": "0.4.0"}

    posted: list[Any] = []

    async def fake_ota_update(*args, **kwargs):
        posted.append((args, kwargs))
        raise AssertionError("plan must not call ota_update_detailed")

    from dcent_toolbox.transport import http as http_module
    from dcent_toolbox.transport import ota as ota_module

    monkeypatch.setattr(http_module, "http_get_json", fake_get_json)
    monkeypatch.setattr(ota_module, "ota_update_detailed", fake_ota_update)

    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {"firmware": str(fw), "wait": True},
            plan_only=True,
        )
    )
    assert isinstance(result, ToolResult)
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"
    assert posted == []
    assert any("/api/system/info" in u for u in seen_urls)
    assert result.rows
    row = result.rows[0]
    assert row["confirmation_state"] == "confirmation_required"
    assert row["ota_state"] == "not_started"
    assert row["manifest_valid"] is True


def test_axe_ota_rejects_unsigned_bare_bin_before_network(monkeypatch, tmp_path):
    fw = tmp_path / "axe.bin"
    fw.write_bytes(b"\xE9" + b"\x00" * 1023)
    seen_urls: list[str] = []

    async def fake_get_json(url, **kwargs):
        seen_urls.append(url)
        return {"ASICModel": "BM1366", "version": "0.4.0"}

    from dcent_toolbox.transport import http as http_module

    monkeypatch.setattr(http_module, "http_get_json", fake_get_json)

    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {"firmware": str(fw), "wait": True},
            plan_only=True,
        )
    )

    assert result.ok is False
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "failed_before_upload"
    assert "companion signed manifest" in result.summary
    assert seen_urls == []


# ---------------------------------------------------------------------------
# axe-ota execute — RALPH 9E/9F proof-ladder mapping
# ---------------------------------------------------------------------------


def _patch_ota_module(monkeypatch, *, upload_state, reboot_state, observed_version=None):
    """Patch ``transport.ota`` with deterministic upload + reboot results."""
    from dcent_toolbox.transport import ota as ota_module

    class _Upload:
        def __init__(self, state):
            self.state = state
            self.message = f"upload={state}"
            self.http_status = 200 if state == ota_module.OTA_UPLOAD_ACCEPTED else 500

    class _Reboot:
        def __init__(self, state, version):
            self.state = state
            self.message = f"reboot={state}"
            self.version = version
            self.model = "BM1366"
            self.board_target = "axe-s3"
            self.device_model = "bitaxe-supra"

    async def fake_upload(ip, fw_path, password=None, timeout=120, on_progress=None):
        if on_progress:
            on_progress(50, "uploading")
        return _Upload(upload_state)

    async def fake_wait(ip, timeout=60, on_progress=None):
        if on_progress:
            on_progress(50, "waiting")
        return _Reboot(reboot_state, observed_version)

    monkeypatch.setattr(ota_module, "ota_update_detailed", fake_upload)
    monkeypatch.setattr(ota_module, "wait_for_reboot_detailed", fake_wait)
    return ota_module


def test_axe_ota_expected_version_match_yields_expected_version_observed(
    monkeypatch, tmp_path,
):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    ota_module = _patch_ota_module(
        monkeypatch,
        upload_state="accepted",
        reboot_state="device_online_after_upload",
        observed_version="0.4.2",
    )

    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {
                "firmware": str(fw),
                "wait": True,
                "expected_version": "0.4.2",
            },
            plan_only=False,
        )
    )
    assert result.ok is True
    assert result.proof_ladder_state == "expected_version_observed"
    assert result.proof_scope == "expected_version_board_model_only"
    row = result.rows[0]
    assert row["proof_ladder_state"] == "expected_version_observed"
    assert row["observed_version"] == "0.4.2"
    assert row["verification_state"] == "expected_version_observed"


def test_axe_ota_no_expected_version_yields_device_online_after_upload(
    monkeypatch, tmp_path,
):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    _patch_ota_module(
        monkeypatch,
        upload_state="accepted",
        reboot_state="device_online_after_upload",
        observed_version="0.4.2",
    )

    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {"firmware": str(fw), "wait": True},
            plan_only=False,
        )
    )
    assert result.proof_ladder_state == "device_online_after_upload"
    assert result.proof_scope == "execution_attempted_only"
    row = result.rows[0]
    assert row["proof_ladder_state"] == "device_online_after_upload"


def test_axe_ota_reboot_timeout_yields_unknown_after_upload(monkeypatch, tmp_path):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    _patch_ota_module(
        monkeypatch,
        upload_state="accepted",
        reboot_state="timeout",
        observed_version=None,
    )

    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {"firmware": str(fw), "wait": True, "expected_version": "0.4.2"},
            plan_only=False,
        )
    )
    assert result.ok is False
    assert result.proof_ladder_state == "unknown_after_upload"
    row = result.rows[0]
    assert row["proof_ladder_state"] == "unknown_after_upload"


def test_axe_ota_upload_rejected_yields_rejected(monkeypatch, tmp_path):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    _patch_ota_module(
        monkeypatch,
        upload_state="rejected",
        reboot_state="timeout",
    )
    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {"firmware": str(fw), "wait": False},
            plan_only=False,
        )
    )
    assert result.proof_ladder_state == "rejected"
    assert result.ok is False


def test_axe_ota_expected_version_mismatch_falls_back(monkeypatch, tmp_path):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    _patch_ota_module(
        monkeypatch,
        upload_state="accepted",
        reboot_state="device_online_after_upload",
        observed_version="0.3.9",
    )
    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42"],
            {"firmware": str(fw), "wait": True, "expected_version": "0.4.2"},
            plan_only=False,
        )
    )
    assert result.proof_ladder_state == "device_online_after_upload"
    row = result.rows[0]
    assert row["observed_version"] == "0.3.9"
    assert row["expected_version"] == "0.4.2"


# ---------------------------------------------------------------------------
# Bulk targets
# ---------------------------------------------------------------------------


def test_axe_ota_bulk_aggregates_envelope(monkeypatch, tmp_path):
    _factory, fw, _manifest, public_hex = _write_signed_dcentaxe_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    _patch_ota_module(
        monkeypatch,
        upload_state="accepted",
        reboot_state="device_online_after_upload",
        observed_version="0.4.2",
    )
    result = asyncio.run(
        run_tool(
            "axe-ota",
            ["192.168.1.42", "192.168.1.43"],
            {"firmware": str(fw), "wait": True, "expected_version": "0.4.2"},
            plan_only=False,
        )
    )
    assert result.proof_ladder_state == "expected_version_observed"
    assert len(result.rows) == 2


# ---------------------------------------------------------------------------
# Wizard meta-entry
# ---------------------------------------------------------------------------


def test_wizard_entry_is_registered_in_axe_collection():
    names = [e.spec.name for e in AXE_ENTRIES]
    assert "install-dcentaxe-wizard" in names
    assert "axe-flash-usb" in names
    assert "axe-ota" in names
    # Wizard must be discoverable as destructive but target-less.
    assert _INSTALL_DCENTAXE_WIZARD_SPEC.risk == "destructive"
    assert _INSTALL_DCENTAXE_WIZARD_SPEC.requires_target is False
    assert _INSTALL_DCENTAXE_WIZARD_SPEC.supports_bulk is False


def test_wizard_entry_handler_returns_advisory_result():
    """If something invokes the wizard handler outside the TUI (e.g. a
    test), we expect a graceful ToolResult, not a crash."""
    result = asyncio.run(
        _WIZARD_ENTRY.handler(
            targets=[],
            args={},
            plan_only=False,
            on_log=None,
        )
    )
    assert isinstance(result, ToolResult)
    assert "wizard" in result.summary.lower() or "wizard" in (result.raw_output or "").lower()
    assert result.device_contact == "none"


# ---------------------------------------------------------------------------
# ToolSpec / argument metadata
# ---------------------------------------------------------------------------


def test_axe_flash_usb_spec_has_plan_mode_and_destructive_risk():
    from dcent_toolbox.tui.tools.wrappers.axe import _AXE_FLASH_USB_SPEC

    assert _AXE_FLASH_USB_SPEC.has_plan_mode is True
    assert _AXE_FLASH_USB_SPEC.risk == "destructive"
    assert _AXE_FLASH_USB_SPEC.requires_target is False
    assert _AXE_FLASH_USB_SPEC.supports_bulk is False


def test_axe_ota_spec_supports_bulk():
    from dcent_toolbox.tui.tools.wrappers.axe import _AXE_OTA_SPEC

    assert _AXE_OTA_SPEC.has_plan_mode is True
    assert _AXE_OTA_SPEC.risk == "destructive"
    assert _AXE_OTA_SPEC.requires_target is True
    assert _AXE_OTA_SPEC.supports_bulk is True
