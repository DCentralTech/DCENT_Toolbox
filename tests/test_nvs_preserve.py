"""Tests for the NVS-preserving ESP flash flow (Milestone 1, PLAN-A).

Offline / mock only — no USB, no esptool, no hardware. These monkeypatch the
esptool read/write primitives in ``dcent_toolbox.cli.commands.nvs`` and the USB
flash transport in ``dcent_toolbox.transport.esptool_flash``, mirroring the
existing ``test_nvs_command.py`` / ``test_esptool_flash.py`` style.

The headline proof: read -> flash -> restore -> verify preserves the NVS bytes
across a flash (the thing TNA's "keep config" checkbox structurally cannot do),
and a verify mismatch RAISES (fail-closed) rather than silently claiming success.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import hashlib
import struct

import pytest

from dcent_toolbox.cli.commands import nvs
from dcent_toolbox.core import nvs_preserve
from dcent_toolbox.transport import esptool_flash


NVS_SIZE = nvs.NVS_DEFAULT_SIZE  # 0x6000


def _make_populated_nvs(ssid: str = "MyHomeWiFi", size: int = NVS_SIZE) -> bytes:
    """Build a minimal but real single-page NVS blob the parser decodes.

    Page 0 is active (state != 0xFFFFFFFF) and holds a namespace-defining entry
    plus one string key ``wifi_ssid``; the remaining pages stay blank (0xFF).
    """
    page = bytearray(b"\xff" * 4096)
    struct.pack_into("<I", page, 0, 0xFFFFFFFE)  # active page state (4 bytes)

    # Namespace entry (ns_idx == 0 defines the namespace for later entries).
    ns = bytearray(b"\xff" * 32)
    ns[0] = 0             # ns_idx
    ns[1] = 0x01          # type u8 (non-0xFF so the entry isn't skipped)
    ns[2] = 1             # span
    ns[3] = 0xFF          # chunk idx
    ns[8:24] = b"wifi".ljust(16, b"\x00")
    ns[24] = 1            # namespace index value
    page[64:96] = ns

    # String entry for key "wifi_ssid" (span=2: this entry + 1 data entry).
    ent = bytearray(b"\xff" * 32)
    ent[0] = 1            # ns_idx = the "wifi" namespace
    ent[1] = 0x21        # str (chunk)
    ent[2] = 2            # span
    ent[3] = 0xFF
    ent[8:24] = b"wifi_ssid".ljust(16, b"\x00")
    struct.pack_into("<H", ent, 24, len(ssid))  # string length in the data field
    page[96:128] = ent

    # The string data entry.
    data_entry = bytearray(b"\xff" * 32)
    data_entry[0:len(ssid)] = ssid.encode()
    page[128:160] = data_entry

    return bytes(page) + b"\xff" * (size - 4096)


class _FakeEspDevice:
    """In-memory model of an ESP32's NVS window for monkeypatching."""

    def __init__(self, nvs_bytes: bytes):
        self.nvs = nvs_bytes
        self.calls: list[str] = []       # ordered log: read / flash / write
        self.writes: list[bytes] = []    # captured write-back payloads

    def read(self, port, offset, size, baud, console):
        self.calls.append("read")
        return self.nvs

    def write(self, port, offset, size, baud, data, console):
        self.calls.append("write")
        self.writes.append(bytes(data))
        self.nvs = bytes(data)
        return True

    async def flash(self, *args, **kwargs):
        self.calls.append("flash")
        return True, "Firmware image written via esptool; boot verification pending"


def _patch_device(monkeypatch, device: _FakeEspDevice) -> None:
    monkeypatch.setattr(nvs, "_read_nvs_partition", device.read)
    monkeypatch.setattr(nvs, "_write_nvs_partition", device.write)
    monkeypatch.setattr(esptool_flash, "usb_flash", device.flash)


# ---------------------------------------------------------------------------
# Sanity: the synthetic seed is a real, decodable NVS blob
# ---------------------------------------------------------------------------


def test_seed_blob_parses_to_wifi_ssid():
    blob = _make_populated_nvs("MyHomeWiFi")
    entries = nvs._parse_nvs_entries(blob)
    matches = [e for e in entries if e["key"] == "wifi_ssid" and e["ns_idx"] != 0]
    assert matches, "seed must contain a decodable wifi_ssid entry"
    assert matches[0]["value"] == "MyHomeWiFi"


# ---------------------------------------------------------------------------
# nvs_looks_populated
# ---------------------------------------------------------------------------


def test_nvs_looks_populated_blank_is_false():
    assert nvs_preserve.nvs_looks_populated(b"\xff" * NVS_SIZE) is False
    assert nvs_preserve.nvs_looks_populated(b"") is False
    assert nvs_preserve.nvs_looks_populated(None) is False


def test_nvs_looks_populated_seeded_is_true():
    assert nvs_preserve.nvs_looks_populated(_make_populated_nvs("MyHomeWiFi")) is True


# ---------------------------------------------------------------------------
# _write_nvs_partition — fail-closed size guard (no esptool/hardware needed)
# ---------------------------------------------------------------------------


def test_write_nvs_partition_refuses_size_mismatch():
    from rich.console import Console

    # Blob shorter than the window is refused BEFORE esptool is even imported,
    # so this never touches hardware.
    assert (
        nvs._write_nvs_partition("COM5", 0x9000, 0x6000, 460800, b"\x00" * 16, Console())
        is False
    )


# ---------------------------------------------------------------------------
# flash_preserving_nvs — the headline round trip
# ---------------------------------------------------------------------------


def test_flash_preserving_nvs_round_trip_preserves_bytes(monkeypatch):
    seed = _make_populated_nvs("MyHomeWiFi")
    dev = _FakeEspDevice(seed)
    _patch_device(monkeypatch, dev)

    ok, msg, proof = asyncio.run(
        nvs_preserve.flash_preserving_nvs(
            "COM5", "factory.bin", baud=460800, erase_first=False,
        )
    )

    assert ok is True
    assert proof["nvs_preserved"] is True
    assert proof["nvs_verify"] == "hash_match"
    assert proof["flash"] == "written"
    # Order is load-bearing: read (pre) -> flash -> write (restore) -> read (verify).
    assert dev.calls == ["read", "flash", "write", "read"]
    # The captured write-back bytes are EXACTLY the pre-flash NVS.
    assert dev.writes == [seed]
    # And the device NVS still decodes the original SSID.
    entries = nvs._parse_nvs_entries(dev.nvs)
    assert any(e["key"] == "wifi_ssid" and e["value"] == "MyHomeWiFi" for e in entries)


def test_flash_preserving_nvs_flash_strictly_between_read_and_restore(monkeypatch):
    dev = _FakeEspDevice(_make_populated_nvs())
    _patch_device(monkeypatch, dev)

    asyncio.run(nvs_preserve.flash_preserving_nvs("COM5", "factory.bin", baud=460800))

    assert dev.calls.index("flash") > dev.calls.index("read")   # read before flash
    assert dev.calls.index("flash") < dev.calls.index("write")  # flash before restore


# ---------------------------------------------------------------------------
# flash_preserving_nvs — verify mismatch RAISES (fail-closed)
# ---------------------------------------------------------------------------


def test_flash_preserving_nvs_verify_mismatch_raises(monkeypatch):
    seed = _make_populated_nvs("MyHomeWiFi")
    corrupt = _make_populated_nvs("SomethingElse")
    reads = [seed, corrupt]  # pre-flash read = seed; post-restore verify read = corrupt

    def fake_read(port, offset, size, baud, console):
        return reads.pop(0)

    writes: list[bytes] = []

    def fake_write(port, offset, size, baud, data, console):
        writes.append(bytes(data))
        return True

    async def fake_flash(*args, **kwargs):
        return True, "written"

    monkeypatch.setattr(nvs, "_read_nvs_partition", fake_read)
    monkeypatch.setattr(nvs, "_write_nvs_partition", fake_write)
    monkeypatch.setattr(esptool_flash, "usb_flash", fake_flash)

    with pytest.raises(nvs_preserve.NvsPreserveError):
        asyncio.run(
            nvs_preserve.flash_preserving_nvs("COM5", "factory.bin", baud=460800)
        )
    # The restore write DID happen (seed) — the raise is on the read-back proof.
    assert writes == [seed]


# ---------------------------------------------------------------------------
# flash_preserving_nvs — fail-closed when NVS is unreadable
# ---------------------------------------------------------------------------


def test_flash_preserving_nvs_unreadable_aborts_before_flash(monkeypatch):
    flashed = {"count": 0}

    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: None)

    def fail_write(*a, **k):
        raise AssertionError("must not write NVS when the pre-read failed")

    async def fail_flash(*a, **k):
        flashed["count"] += 1
        raise AssertionError("must not flash when the preserve pre-read failed")

    monkeypatch.setattr(nvs, "_write_nvs_partition", fail_write)
    monkeypatch.setattr(esptool_flash, "usb_flash", fail_flash)

    ok, msg, proof = asyncio.run(
        nvs_preserve.flash_preserving_nvs("COM5", "factory.bin", baud=460800)
    )
    assert ok is False
    assert flashed["count"] == 0
    assert proof["nvs_read"] == "unreadable"
    assert "--no-preserve-nvs" in msg


# ---------------------------------------------------------------------------
# flash_preserving_nvs — blank NVS: flash but skip restore
# ---------------------------------------------------------------------------


def test_flash_preserving_nvs_blank_nvs_skips_restore(monkeypatch):
    dev = _FakeEspDevice(b"\xff" * NVS_SIZE)
    _patch_device(monkeypatch, dev)

    ok, msg, proof = asyncio.run(
        nvs_preserve.flash_preserving_nvs("COM5", "factory.bin", baud=460800)
    )
    assert ok is True
    assert proof["nvs_preserved"] is False
    assert proof["nvs_verify"] == "skipped_blank_nvs"
    assert dev.calls == ["read", "flash"]  # no write, no verify read
    assert dev.writes == []


# ---------------------------------------------------------------------------
# flash_preserving_nvs — a failed flash never triggers a restore
# ---------------------------------------------------------------------------


def test_flash_preserving_nvs_flash_failure_no_restore(monkeypatch):
    dev = _FakeEspDevice(_make_populated_nvs())

    async def fail_flash(*a, **k):
        dev.calls.append("flash")
        return False, "esptool exited with code 1"

    monkeypatch.setattr(nvs, "_read_nvs_partition", dev.read)
    monkeypatch.setattr(nvs, "_write_nvs_partition", dev.write)
    monkeypatch.setattr(esptool_flash, "usb_flash", fail_flash)

    ok, msg, proof = asyncio.run(
        nvs_preserve.flash_preserving_nvs("COM5", "factory.bin", baud=460800)
    )
    assert ok is False
    assert proof["flash"] == "failed"
    assert dev.writes == []  # never restored over a failed flash


# ---------------------------------------------------------------------------
# flash.py wiring — _resolve_preserve_nvs default logic
# ---------------------------------------------------------------------------


def test_preserve_nvs_default_on_for_factory_off_for_others():
    from dcent_toolbox.cli.commands import flash

    fac = flash.FirmwareInspection("esp32_bin", "factory", "")
    app = flash.FirmwareInspection("esp32_bin", "app", "")
    upd = flash.FirmwareInspection("esp32_bin", "update", "")
    elf = flash.FirmwareInspection("esp32_elf", "elf", "")

    # Default (no explicit flag): ON for factory only.
    assert flash._resolve_preserve_nvs(None, fac) is True
    assert flash._resolve_preserve_nvs(None, app) is False
    assert flash._resolve_preserve_nvs(None, upd) is False
    assert flash._resolve_preserve_nvs(None, elf) is False
    # Explicit flag wins for bins; ELF is always OFF (bin-only esptool path).
    assert flash._resolve_preserve_nvs(True, app) is True
    assert flash._resolve_preserve_nvs(False, fac) is False
    assert flash._resolve_preserve_nvs(True, elf) is False


# ---------------------------------------------------------------------------
# flash.py wiring — _usb_flash routes through the preserve orchestrator
# ---------------------------------------------------------------------------


def _usb_args(firmware, **overrides) -> argparse.Namespace:
    base = dict(
        firmware=str(firmware),
        output_format="json",
        yes=True,
        dry_run=False,
        serial="COM9",
        list_ports=False,
        baud=460800,
        erase=False,
        reset=False,
        partition_table=None,
        password=None,
        concurrency=1,
        accept_ds4432u_risk=[f"ds-install-v2@COM9@unverified@unknown@usb-factory@{hashlib.sha256(firmware.read_bytes()).hexdigest()}"],
        accept_unsigned_esp_lab_only=True,
        accept_elf_dev=False,
        preserve_nvs=True,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _patch_validate_esp32(monkeypatch):
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "ESP32 .bin image (4096 bytes)"),
    )


def test_usb_flash_preserve_nvs_routes_through_orchestrator(monkeypatch, tmp_path, capsys):
    from dcent_toolbox.cli.commands import flash

    firmware = tmp_path / "dcentaxe.bin"  # app image; preserve forced ON explicitly
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    dev = _FakeEspDevice(_make_populated_nvs("MyHomeWiFi"))
    _patch_device(monkeypatch, dev)
    _patch_validate_esp32(monkeypatch)

    args = _usb_args(firmware, preserve_nvs=True)
    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=False)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is True
    assert row["proof_ladder_state"] == "upload_accepted"
    assert "nvs_preserved=true" in row["detail"]
    assert "verify=hash_match" in row["detail"]
    # The preserve orchestrator actually ran (read/flash/write/read).
    assert dev.calls == ["read", "flash", "write", "read"]


def test_usb_flash_no_preserve_uses_bare_usb_flash(monkeypatch, tmp_path, capsys):
    from dcent_toolbox.cli.commands import flash

    firmware = tmp_path / "dcentaxe.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    dev = _FakeEspDevice(_make_populated_nvs())
    _patch_device(monkeypatch, dev)
    _patch_validate_esp32(monkeypatch)

    args = _usb_args(firmware, preserve_nvs=False)
    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=False)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is True
    # No NVS read/write — bare usb_flash only.
    assert dev.calls == ["flash"]
    assert "nvs_preserved" not in row["detail"]


def test_usb_flash_preserve_verify_mismatch_reports_failure(monkeypatch, tmp_path, capsys):
    from dcent_toolbox.cli.commands import flash

    firmware = tmp_path / "dcentaxe.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    seed = _make_populated_nvs("MyHomeWiFi")
    corrupt = _make_populated_nvs("SomethingElse")
    reads = [seed, corrupt]
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: reads.pop(0))
    monkeypatch.setattr(nvs, "_write_nvs_partition", lambda *a, **k: True)

    async def fake_flash(*a, **k):
        return True, "written"

    monkeypatch.setattr(esptool_flash, "usb_flash", fake_flash)
    _patch_validate_esp32(monkeypatch)

    args = _usb_args(firmware, preserve_nvs=True)
    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=False)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is False
    assert "hash_mismatch" in row["detail"]


def test_usb_flash_dry_run_factory_default_preserve_on(capsys, tmp_path):
    from dcent_toolbox.cli.commands import flash

    # "factory" in the name -> image_type=factory -> preserve default ON.
    # No "-factory.bin" suffix -> no companion manifest -> lab-override path.
    firmware = tmp_path / "factory.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    args = _usb_args(firmware, dry_run=True, yes=False, preserve_nvs=None, accept_ds4432u_risk=[])
    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=True)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is True
    assert row["flash_state"] == "dry_run_ready"
    assert not row["risk_acknowledged"] and "COM9@unverified@unknown@usb-factory@" in row["risk_scope"]
    assert "NVS-preserve is ON" in row["detail"]


# ---------------------------------------------------------------------------
# nvs backup / nvs restore CLI subcommands
# ---------------------------------------------------------------------------


def _backup_args(**overrides) -> argparse.Namespace:
    base = dict(
        nvs_action="backup",
        port="COM5",
        output="nvs.bin",
        offset=0x9000,
        size=0x6000,
        baud=460800,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _restore_args(**overrides) -> argparse.Namespace:
    base = dict(
        nvs_action="restore",
        port="COM5",
        source="nvs.bin",
        offset=0x9000,
        size=0x6000,
        baud=460800,
        no_verify=False,
        dry_run=False,
        yes=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def test_nvs_backup_dry_run_does_not_contact_usb(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(
        nvs, "_read_nvs_partition",
        lambda *a, **k: pytest.fail("_read_nvs_partition must not run in --dry-run"),
    )
    nvs.run_backup(_backup_args(dry_run=True, output=str(tmp_path / "nvs.bin")))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["nvs_backup_state"] == "dry_run_ready"
    assert result["proof_scope"] == "not_target_contacted"


def test_nvs_backup_saves_file(capsys, monkeypatch, tmp_path):
    seed = _make_populated_nvs("MyHomeWiFi")
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: seed)
    out = tmp_path / "nvs.bin"

    nvs.run_backup(_backup_args(output=str(out)))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is True
    assert result["nvs_backup_state"] == "backup_saved"
    assert result["proof_scope"] == "target_observed"
    assert result["bytes_saved"] == len(seed)
    assert out.read_bytes() == seed


def test_nvs_backup_unreadable_exits(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: None)
    with pytest.raises(SystemExit):
        nvs.run_backup(_backup_args(output=str(tmp_path / "nvs.bin")))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is False
    assert result["nvs_backup_state"] == "partition_unreadable"
    assert result["proof_scope"] == "target_unreachable"


def test_nvs_restore_dry_run_no_contact(capsys, monkeypatch, tmp_path):
    src = tmp_path / "nvs.bin"
    src.write_bytes(_make_populated_nvs())
    monkeypatch.setattr(
        nvs, "_write_nvs_partition",
        lambda *a, **k: pytest.fail("_write_nvs_partition must not run in --dry-run"),
    )

    nvs.run_restore(_restore_args(source=str(src), dry_run=True))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["nvs_restore_state"] == "dry_run_ready"
    assert result["proof_scope"] == "not_target_contacted"
    assert result["confirmation_state"] == "not_required_dry_run"


def test_nvs_restore_requires_yes_in_structured(capsys, monkeypatch, tmp_path):
    src = tmp_path / "nvs.bin"
    src.write_bytes(_make_populated_nvs())
    monkeypatch.setattr(
        nvs, "_write_nvs_partition",
        lambda *a, **k: pytest.fail("must not write without --yes"),
    )

    nvs.run_restore(_restore_args(source=str(src), yes=False))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is False
    assert result["nvs_restore_state"] == "confirmation_required"
    assert result["confirmation_state"] == "required"


def test_nvs_restore_missing_source_fails_closed(capsys, tmp_path):
    with pytest.raises(SystemExit):
        nvs.run_restore(_restore_args(source=str(tmp_path / "nope.bin"), yes=True))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is False
    assert result["nvs_restore_state"] == "source_invalid"
    assert result["proof_ladder_state"] == "local_artifact_only"


def test_nvs_restore_oversized_source_refused(capsys, tmp_path):
    src = tmp_path / "big.bin"
    src.write_bytes(b"\x00" * (0x6000 + 16))
    with pytest.raises(SystemExit):
        nvs.run_restore(_restore_args(source=str(src), yes=True))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["nvs_restore_state"] == "source_invalid"


def test_nvs_restore_writes_and_verifies(capsys, monkeypatch, tmp_path):
    seed = _make_populated_nvs("MyHomeWiFi")
    src = tmp_path / "nvs.bin"
    src.write_bytes(seed)
    written: list[bytes] = []

    def fake_write(port, offset, size, baud, data, console):
        written.append(bytes(data))
        return True

    monkeypatch.setattr(nvs, "_write_nvs_partition", fake_write)
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: seed)  # verify read-back

    nvs.run_restore(_restore_args(source=str(src), yes=True))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is True
    assert result["nvs_restore_state"] == "restore_written"
    assert result["proof_ladder_state"] == "upload_accepted"
    assert result["proof_scope"] == "image_written_only"
    assert result["verify_state"] == "hash_match"
    assert written == [seed]


def test_nvs_restore_verify_mismatch_fails_closed(capsys, monkeypatch, tmp_path):
    seed = _make_populated_nvs("MyHomeWiFi")
    corrupt = _make_populated_nvs("SomethingElse")
    src = tmp_path / "nvs.bin"
    src.write_bytes(seed)

    monkeypatch.setattr(nvs, "_write_nvs_partition", lambda *a, **k: True)
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: corrupt)

    with pytest.raises(SystemExit):
        nvs.run_restore(_restore_args(source=str(src), yes=True))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is False
    assert result["nvs_restore_state"] == "verify_mismatch"
    assert result["verify_state"] == "hash_mismatch"


def test_nvs_backup_restore_round_trip_via_cli(capsys, monkeypatch, tmp_path):
    """End-to-end at the CLI layer: backup a device's NVS to a file, then
    restore that file back and verify — all fully mocked."""
    seed = _make_populated_nvs("RoundTripSSID")
    out = tmp_path / "roundtrip.bin"

    # Backup: device -> file.
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: seed)
    nvs.run_backup(_backup_args(output=str(out)))
    capsys.readouterr()  # drain
    assert out.read_bytes() == seed

    # Restore: file -> device, with a read-back verify that matches.
    written: list[bytes] = []
    monkeypatch.setattr(
        nvs, "_write_nvs_partition",
        lambda port, offset, size, baud, data, console: (written.append(bytes(data)) or True),
    )
    nvs.run_restore(_restore_args(source=str(out), yes=True))

    result = json.loads(capsys.readouterr().out)["result"]
    assert result["success"] is True
    assert result["verify_state"] == "hash_match"
    assert written == [seed]
