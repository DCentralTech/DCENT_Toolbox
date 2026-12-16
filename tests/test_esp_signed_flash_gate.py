# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Regression pins for the ESP signed-flash fail-OPEN fix (customer surface).

THE BUG (recon-confirmed): the DCENT_axe ESP signed-manifest gate was
NAME-triggered. ``candidate_dcentaxe_manifest_path`` only derived a manifest for
``-factory.bin`` / ``-update.bin`` names, so renaming an official image made the
candidate ``None`` and:
  * ``cli/commands/flash.py`` (USB serial) returned ``(True, "")`` — FAIL OPEN,
  * ``cli/commands/ota.py`` + ``transport/ota.py`` skipped the manifest check.
Renaming the official image therefore bypassed Ed25519 signature verification.
The TUI (``tui/tools/wrappers/axe.py``) correctly failed closed.

These tests pin the fix:
  1. A renamed official factory/update image now FAILS CLOSED on the CLI
     (matching the TUI), because discovery is CONTENT-triggered.
  2. An official correctly-named signed image + manifest VERIFIES with the
     baked DEFAULT_ESP_OTA_PUBKEY_HEX trust anchor and NO env var set.
  3. The explicit ``--accept-unsigned-esp-lab-only`` override allows a raw bin,
     with a loud non-suppressible warning; a present-but-invalid manifest is
     NOT rescued by the override.
  4. An unsigned developer ELF is gated behind ``--accept-elf-dev``.

All tests are offline; no miner is contacted.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from dcent_toolbox.cli.commands import flash as flash_cmd
from dcent_toolbox.core import firmware_validator as fv
from dcent_toolbox.core.firmware_validator import (
    ESP_UNSIGNED_LAB_ONLY_WARNING,
    discover_dcentaxe_manifest_for_image,
    get_default_esp_ota_pubkey_hex,
    validate_dcentaxe_esp_flash,
    _resolve_esp_ota_public_key_hex,
)
from dcent_toolbox.tui.tools.wrappers import axe as axe_mod


# ---------------------------------------------------------------------------
# Fixture builder — a self-consistent, Ed25519-signed DCENT_axe bundle.
# ---------------------------------------------------------------------------


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_signed_bundle(
    tmp_path: Path,
    *,
    board_target: str = "bitaxe-gamma",
    device_model: str = "gamma",
    sign: bool = True,
) -> tuple[Path, Path, Path, str]:
    """Write factory.bin + update.bin + (optionally signed) manifest.

    Returns ``(factory_path, update_path, manifest_path, public_hex)``.
    ``public_hex`` is "" when ``sign=False``.
    """
    version = "0.3.0"
    prefix = f"dcentaxe-{board_target}-{version}"
    factory_path = tmp_path / f"{prefix}-factory.bin"
    update_path = tmp_path / f"{prefix}-update.bin"
    manifest_path = tmp_path / f"{prefix}-manifest.json"

    bootloader = b"\xE9\x01" + b"B" * 4094
    partition_table = b"P" * 3072
    ota_data = b"O" * 8192
    update = b"\xE9\x01" + b"U" * 65534
    factory = bytearray(b"\xff" * (0x20000 + len(update)))
    slices = {
        "bootloader": (0x0, bootloader),
        "partition-table": (0x8000, partition_table),
        "ota-data-initial": (0xF000, ota_data),
        "update": (0x20000, update),
    }
    for offset, data in slices.values():
        factory[offset : offset + len(data)] = data
    factory_path.write_bytes(factory)
    update_path.write_bytes(update)

    factory_sha = _sha(factory)
    update_sha = _sha(update)
    manifest = {
        "schema": 1,
        "product": "DCENT_axe",
        "family": "bitaxe",
        "packageType": "esp32-factory-and-ota-bundle",
        "boardTarget": board_target,
        "deviceModel": device_model,
        "version": version,
        "ota": {"appPartition": "ota_0", "slotSize": 3145728, "updateFitsSlot": True},
        "factorySha256": factory_sha,
        "factoryFlashMap": [
            {"name": name, "offset": offset, "size": len(data), "sha256": _sha(data)}
            for name, (offset, data) in slices.items()
        ],
        "payloads": [
            {"name": "factory", "path": factory_path.name, "size": len(factory), "sha256": factory_sha},
            {"name": "update", "path": update_path.name, "size": len(update), "sha256": update_sha},
            {"name": "manifest", "path": manifest_path.name, "size": None, "sha256": None},
        ],
    }
    public_hex = ""
    if sign:
        private_key = Ed25519PrivateKey.generate()
        public_hex = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        ota_message = (
            "schema=2\n"
            f"board_target={board_target}\n"
            f"device_model={device_model}\n"
            f"version={version}\n"
            f"size={len(update)}\n"
            f"sha256={update_sha}\n"
        ).encode("ascii")
        bundle_message = (
            "schema=2\n"
            f"board_target={board_target}\n"
            f"device_model={device_model}\n"
            f"version={version}\n"
            f"update_size={len(update)}\n"
            f"update_sha256={update_sha}\n"
            f"factory_size={len(factory)}\n"
            f"factory_sha256={factory_sha}\n"
        ).encode("ascii")
        manifest.update(
            {
                "signatureAlgorithm": "ed25519",
                "otaSignatureAlgorithm": "ed25519",
                "keyId": "test-key",
                "otaKeyId": "test-key",
                "signature": private_key.sign(bundle_message).hex(),
                "otaSignature": private_key.sign(ota_message).hex(),
            }
        )
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return factory_path, update_path, manifest_path, public_hex


def _usb_args(firmware: Path, **overrides) -> argparse.Namespace:
    base = dict(
        firmware=str(firmware),
        output_format="json",
        yes=False,
        dry_run=True,
        serial="COM9",
        list_ports=False,
        baud=460800,
        erase=False,
        reset=False,
        partition_table=None,
        password=None,
        concurrency=1,
        accept_unsigned_esp_lab_only=False,
        accept_elf_dev=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# 1. Shared validator — content-triggered, fail-closed
# ---------------------------------------------------------------------------


def test_validator_renamed_factory_fails_closed_even_with_key(tmp_path, monkeypatch):
    """Renaming the official factory image AWAY from its manifest reference
    cannot bypass the gate — discovery is content-based, not suffix-based."""
    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "firmware.bin"
    factory.rename(renamed)

    # No manifest references "firmware.bin" -> discovery returns None.
    assert discover_dcentaxe_manifest_for_image(renamed) is None

    gate = validate_dcentaxe_esp_flash(renamed, required_payload_name="factory")
    assert gate.ok is False
    assert gate.lab_override_used is False
    assert "companion signed manifest" in gate.detail


def test_validator_renamed_update_fails_closed_even_with_key(tmp_path, monkeypatch):
    _factory, update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "ota.bin"
    update.rename(renamed)

    gate = validate_dcentaxe_esp_flash(renamed, required_payload_name="update")
    assert gate.ok is False
    assert "companion signed manifest" in gate.detail


def test_validator_baked_default_pubkey_verifies_without_env(tmp_path, monkeypatch):
    """An official, correctly-named signed image verifies via the baked-in
    DEFAULT_ESP_OTA_PUBKEY_HEX trust anchor with NO env var set."""
    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_HEX", raising=False)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_FILE", raising=False)
    # Stand in for an operator-baked default (see DEFAULT_ESP_OTA_PUBKEY_HEX
    # TODO: the authoritative ESP OTA key is a CI secret, not committed).
    monkeypatch.setattr(fv, "DEFAULT_ESP_OTA_PUBKEY_HEX", public_hex)

    assert get_default_esp_ota_pubkey_hex() == public_hex
    assert _resolve_esp_ota_public_key_hex() == (public_hex, "baked_default")

    gate = validate_dcentaxe_esp_flash(factory, required_payload_name="factory")
    assert gate.ok is True
    assert gate.manifest_verified is True
    assert gate.manifest is not None
    assert gate.manifest.board_target == "bitaxe-gamma"
    assert "signatures verified via baked_default" in gate.detail


def test_validator_pubkey_file_accepts_pem(tmp_path, monkeypatch):
    """The ESP OTA key-file override accepts PEM, matching audit-self output."""
    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_file = tmp_path / "esp-ota.pub"
    key_file.write_bytes(pem)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_HEX", raising=False)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_FILE", str(key_file))
    monkeypatch.setattr(fv, "DEFAULT_ESP_OTA_PUBKEY_HEX", "")

    assert _resolve_esp_ota_public_key_hex() == (public_hex, "DCENT_OTA_PUBLIC_KEY_FILE")
    gate = validate_dcentaxe_esp_flash(factory, required_payload_name="factory")
    assert gate.ok is True
    assert "signatures verified via DCENT_OTA_PUBLIC_KEY_FILE" in gate.detail


def test_validator_empty_default_keeps_env_mandatory(tmp_path, monkeypatch):
    """The shipped default is empty (no authoritative key committed): an
    official signed image hard-fails without an env/arg key — fail-closed."""
    factory, _update, _manifest, _public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_HEX", raising=False)
    monkeypatch.setattr(fv, "DEFAULT_ESP_OTA_PUBKEY_HEX", "")

    assert _resolve_esp_ota_public_key_hex() == ("", "")
    gate = validate_dcentaxe_esp_flash(factory, required_payload_name="factory")
    assert gate.ok is False
    assert "requires DCENT_OTA_PUBLIC_KEY_HEX" in gate.detail


def test_validator_lab_override_allows_raw_bin(tmp_path):
    raw = tmp_path / "stock-axeos.bin"
    raw.write_bytes(b"\xE9" + b"\x00" * 4095)

    refused = validate_dcentaxe_esp_flash(raw, required_payload_name="factory")
    assert refused.ok is False

    allowed = validate_dcentaxe_esp_flash(
        raw, required_payload_name="factory", accept_unsigned_esp_lab_only=True
    )
    assert allowed.ok is True
    assert allowed.lab_override_used is True
    assert allowed.detail == ESP_UNSIGNED_LAB_ONLY_WARNING


def test_validator_present_but_invalid_manifest_not_rescued_by_override(tmp_path, monkeypatch):
    """A signed bundle with NO public key configured is present-but-invalid;
    the lab override only rescues the no-manifest (raw bin) case."""
    factory, _update, _manifest, _public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_HEX", raising=False)
    monkeypatch.setattr(fv, "DEFAULT_ESP_OTA_PUBKEY_HEX", "")

    gate = validate_dcentaxe_esp_flash(
        factory, required_payload_name="factory", accept_unsigned_esp_lab_only=True
    )
    assert gate.ok is False
    assert gate.lab_override_used is False
    assert "requires DCENT_OTA_PUBLIC_KEY_HEX" in gate.detail


def test_validator_content_discovery_finds_renamed_but_referenced_bundle(tmp_path, monkeypatch):
    """If the operator renames the image AND the manifest references the new
    name, the content-triggered discovery still finds + verifies it (a legit
    re-packaged signed bundle, distinct from the rename-to-bypass attack)."""
    factory, _update, manifest_path, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "myfw.bin"
    factory.rename(renamed)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in data["payloads"]:
        if entry["name"] == "factory":
            entry["path"] = renamed.name
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    assert discover_dcentaxe_manifest_for_image(renamed) == manifest_path
    gate = validate_dcentaxe_esp_flash(renamed, required_payload_name="factory")
    assert gate.ok is True
    assert gate.manifest_verified is True


# ---------------------------------------------------------------------------
# 2. CLI USB flash — fail-closed parity with the TUI + override + ELF gate
# ---------------------------------------------------------------------------


def test_usb_flash_renamed_factory_fails_closed_matches_tui(tmp_path, monkeypatch, capsys):
    """THE BUG: a renamed official factory image used to FAIL OPEN on the CLI.
    It must now FAIL CLOSED (matching the TUI), even with a key configured."""
    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "firmware.bin"
    factory.rename(renamed)

    args = _usb_args(renamed, output_format="json", dry_run=True)
    flash_cmd._usb_flash(flash_cmd.Console(), args, "COM9", fmt="json", dry_run=True)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is False
    assert "companion signed manifest" in row["detail"]


def test_usb_flash_official_signed_verifies_with_baked_default_no_env(tmp_path, monkeypatch, capsys):
    """Happy path: a correctly-named signed factory + manifest verifies via the
    baked default trust anchor with NO env var set."""
    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_HEX", raising=False)
    monkeypatch.setattr(fv, "DEFAULT_ESP_OTA_PUBKEY_HEX", public_hex)

    args = _usb_args(factory, output_format="json", dry_run=True)
    flash_cmd._usb_flash(flash_cmd.Console(), args, "COM9", fmt="json", dry_run=True)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is True
    assert row["flash_state"] == "dry_run_ready"
    assert "boardTarget=bitaxe-gamma" in row["detail"]


def test_usb_flash_lab_override_allows_raw_bin_with_loud_warning(tmp_path, monkeypatch, capsys):
    raw_bytes = b"\xE9" + b"\x00" * 4095
    raw = tmp_path / "stock-axeos.bin"
    raw.write_bytes(raw_bytes)
    ds_scope = f"ds-install-v2@COM9@unverified@unknown@usb-factory@{hashlib.sha256(raw_bytes).hexdigest()}"

    async def fake_usb_flash(*args, **kwargs):
        return True, "Firmware image written via esptool; boot verification pending"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "ESP32 .bin image (4096 bytes)"),
    )

    args = _usb_args(
        raw,
        output_format="json",
        dry_run=False,
        yes=True,
        accept_unsigned_esp_lab_only=True,
        accept_ds4432u_risk=[ds_scope],
    )
    flash_cmd._usb_flash(flash_cmd.Console(), args, "COM9", fmt="json", dry_run=False)

    captured = capsys.readouterr()
    row = json.loads(captured.out)["results"][0]
    assert row["success"] is True
    # Loud, non-suppressible warning goes to stderr (keeps JSON stdout clean).
    assert "WARNING" in captured.err


def test_usb_flash_raw_bin_without_override_fails_closed(tmp_path, capsys):
    raw = tmp_path / "stock-axeos.bin"
    raw.write_bytes(b"\xE9" + b"\x00" * 4095)

    args = _usb_args(raw, output_format="json", dry_run=True)
    flash_cmd._usb_flash(flash_cmd.Console(), args, "COM9", fmt="json", dry_run=True)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is False
    assert "companion signed manifest" in row["detail"]


def test_usb_flash_elf_gated_without_flag(tmp_path, capsys):
    elf = tmp_path / "dcentaxe.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * (64 * 1024))

    args = _usb_args(elf, output_format="json", dry_run=True)
    flash_cmd._usb_flash(flash_cmd.Console(), args, "COM9", fmt="json", dry_run=True)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is False
    assert "developer ELF" in row["detail"]
    assert "--accept-elf-dev" in row["detail"]


def test_usb_flash_elf_allowed_with_flag_warns(tmp_path, monkeypatch, capsys):
    elf_bytes = b"\x7fELF" + b"\x00" * (64 * 1024)
    elf = tmp_path / "dcentaxe.elf"
    elf.write_bytes(elf_bytes)
    ds_scope = f"ds-install-v2@COM9@unverified@unknown@usb-factory@{hashlib.sha256(elf_bytes).hexdigest()}"

    async def fake_usb_flash(*args, **kwargs):
        return True, "Firmware image written via espflash; boot verification pending"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)

    args = _usb_args(
        elf,
        output_format="json",
        dry_run=False,
        yes=True,
        accept_elf_dev=True,
        accept_ds4432u_risk=[ds_scope],
    )
    flash_cmd._usb_flash(flash_cmd.Console(), args, "COM9", fmt="json", dry_run=False)

    captured = capsys.readouterr()
    row = json.loads(captured.out)["results"][0]
    assert row["success"] is True
    assert "WARNING" in captured.err


# ---------------------------------------------------------------------------
# 3. OTA path — fail-closed parity (transport + CLI)
# ---------------------------------------------------------------------------


def test_ota_transport_renamed_update_fails_closed(tmp_path, monkeypatch):
    """The OTA transport (last line of defense before any device contact) must
    fail closed on a renamed update image — no network call is attempted."""
    from dcent_toolbox.transport.ota import OTA_UPLOAD_FAILED_BEFORE_UPLOAD, ota_update_detailed

    _factory, update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "firmware.bin"
    update.rename(renamed)

    result = asyncio.run(ota_update_detailed("192.0.2.10", renamed))
    assert result.state == OTA_UPLOAD_FAILED_BEFORE_UPLOAD
    assert "companion signed manifest" in result.message


def test_ota_cli_renamed_update_fails_closed(tmp_path, monkeypatch, capsys):
    """`dcent ota update` with a renamed image fails closed BEFORE any device
    contact (the run_update fail-open is fixed)."""
    from dcent_toolbox.cli.commands import ota as ota_cmd
    from dcent_toolbox.core.miner import Miner

    _factory, update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "firmware.bin"
    update.rename(renamed)

    called = {"check_port": False}

    async def fake_check_port(*args, **kwargs):
        called["check_port"] = True
        return True

    monkeypatch.setattr(ota_cmd, "get_targets", lambda args: [Miner(ip="192.0.2.10")])
    monkeypatch.setattr(ota_cmd, "check_port", fake_check_port)

    args = argparse.Namespace(
        firmware=str(renamed),
        output_format="table",
        wait=False,
        dry_run=False,
        timeout=120,
        accept_unsigned_esp_lab_only=False,
    )
    ota_cmd.run_update(args)

    # Rich word-wraps table-mode console output, so normalize whitespace before
    # substring checks.
    out = " ".join(capsys.readouterr().out.split())
    assert "Invalid firmware manifest" in out
    assert "companion signed manifest" in out
    assert called["check_port"] is False  # never reached the network


# ---------------------------------------------------------------------------
# 4. TUI parity — the TUI was already fail-closed; pin it stays that way and
#    now shares the one validator.
# ---------------------------------------------------------------------------


def test_tui_usb_renamed_factory_fails_closed(tmp_path, monkeypatch):
    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "firmware.bin"
    factory.rename(renamed)

    ok, detail = axe_mod._validate_dcentaxe_usb_factory_payload(renamed)
    assert ok is False
    assert "companion signed manifest" in detail


# ---------------------------------------------------------------------------
# 5. `dcent build-flash` — iteration-2 fix: the surviving FAIL-OPEN path.
#
# build-flash used to call esptool ``usb_flash()`` after only a warn-only
# 0xE9-magic/size check, with NO signed-manifest gate, NO ELF gate, and NO
# override. It now routes through the SAME shared content-triggered validator as
# `dcent flash --serial`, with the same two overrides + loud stderr warning.
# ---------------------------------------------------------------------------


def _build_flash_args(firmware=None, build_dir=None, **overrides) -> argparse.Namespace:
    base = dict(
        firmware=str(firmware) if firmware else None,
        build_dir=str(build_dir) if build_dir else ".",
        port="COM9",
        baud=115200,
        flash_baud=460800,
        no_monitor=True,
        erase=False,
        yes=False,
        accept_unsigned_esp_lab_only=False,
        accept_elf_dev=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _neutralize_post_flash_reset(monkeypatch):
    """Stop build-flash's Step-3 reset from touching a real serial/esptool."""
    import subprocess
    import types

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=0, stderr=""),
    )


def test_build_flash_renamed_factory_fails_closed(tmp_path, monkeypatch, capsys):
    """THE iteration-2 BUG: a renamed official factory image used to FAIL OPEN on
    `dcent build-flash`. It must now FAIL CLOSED and never reach usb_flash()."""
    from dcent_toolbox.cli.commands import build_flash as bf

    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    renamed = tmp_path / "firmware.bin"
    factory.rename(renamed)

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "written"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)

    bf.run(_build_flash_args(firmware=renamed))

    out = capsys.readouterr().out
    assert "companion signed manifest" in out
    assert called["flash"] is False


def test_build_flash_raw_bin_without_override_fails_closed(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import build_flash as bf

    raw = tmp_path / "stock-axeos.bin"
    raw.write_bytes(b"\xE9" + b"\x00" * 4095)

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "written"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)

    bf.run(_build_flash_args(firmware=raw))

    out = capsys.readouterr().out
    assert "companion signed manifest" in out
    assert called["flash"] is False


def test_build_flash_elf_gated_without_flag(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import build_flash as bf

    elf = tmp_path / "dcentaxe.elf"
    elf.write_bytes(b"\x7fELF" + b"\x00" * (64 * 1024))

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "written"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)

    bf.run(_build_flash_args(firmware=elf))

    out = capsys.readouterr().out
    assert "developer ELF" in out
    assert "--accept-elf-dev" in out
    assert called["flash"] is False


def test_build_flash_raw_bin_with_override_proceeds_with_warning(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import build_flash as bf

    raw_bytes = b"\xE9" + b"\x00" * 4095
    raw = tmp_path / "stock-axeos.bin"
    raw.write_bytes(raw_bytes)
    ds_scope = f"ds-install-v2@COM9@unverified@unknown@usb-factory@{hashlib.sha256(raw_bytes).hexdigest()}"

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "Firmware image written via esptool; boot verification pending"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "ESP32 .bin image (4096 bytes)"),
    )
    _neutralize_post_flash_reset(monkeypatch)

    bf.run(
        _build_flash_args(
            firmware=raw,
            yes=True,
            accept_unsigned_esp_lab_only=True,
            accept_ds4432u_risk=[ds_scope],
        )
    )

    captured = capsys.readouterr()
    assert called["flash"] is True
    # Loud, non-suppressible warning goes to stderr.
    assert "WARNING" in captured.err


def test_build_flash_elf_with_flag_proceeds_with_warning(tmp_path, monkeypatch, capsys):
    from dcent_toolbox.cli.commands import build_flash as bf

    elf_bytes = b"\x7fELF" + b"\x00" * (64 * 1024)
    elf = tmp_path / "dcentaxe.elf"
    elf.write_bytes(elf_bytes)
    ds_scope = f"ds-install-v2@COM9@unverified@unknown@usb-factory@{hashlib.sha256(elf_bytes).hexdigest()}"

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "Firmware image written via espflash; boot verification pending"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)
    _neutralize_post_flash_reset(monkeypatch)

    bf.run(
        _build_flash_args(
            firmware=elf,
            yes=True,
            accept_elf_dev=True,
            accept_ds4432u_risk=[ds_scope],
        )
    )

    captured = capsys.readouterr()
    assert called["flash"] is True
    assert "WARNING" in captured.err


def test_tui_build_flash_fails_closed_on_unsigned(tmp_path, monkeypatch):
    """The TUI build-flash wrapper is strictly fail-closed (no unsigned override
    surfaced) and never reaches usb_flash() for an unsigned ESP image."""
    from dcent_toolbox.tui.tools.wrappers import extras as extras_mod

    raw = tmp_path / "stock-axeos.bin"
    raw.write_bytes(b"\xE9" + b"\x00" * 4095)

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "written"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)

    result = asyncio.run(
        extras_mod._run_build_flash(
            targets=[],
            args={"port": "COM9", "firmware": str(raw)},
            plan_only=False,
            on_log=None,
        )
    )

    assert result.ok is False
    assert called["flash"] is False
    assert "companion signed manifest" in (result.summary or "")


def test_tui_build_flash_signed_factory_passes_gate(tmp_path, monkeypatch):
    """A correctly-named signed factory image clears the strict TUI gate (it then
    proceeds into the gated CLI handler, which we stub out at the flash boundary)."""
    from dcent_toolbox.tui.tools.wrappers import extras as extras_mod

    factory, _update, _manifest, public_hex = _write_signed_bundle(tmp_path)
    monkeypatch.setattr(fv, "DEFAULT_ESP_OTA_PUBKEY_HEX", public_hex)
    monkeypatch.delenv("DCENT_OTA_PUBLIC_KEY_HEX", raising=False)

    called = {"flash": False}

    async def fake_usb_flash(*args, **kwargs):
        called["flash"] = True
        return True, "Firmware image written via esptool; boot verification pending"

    monkeypatch.setattr("dcent_toolbox.transport.esptool_flash.usb_flash", fake_usb_flash)
    _neutralize_post_flash_reset(monkeypatch)

    result = asyncio.run(
        extras_mod._run_build_flash(
            targets=[],
            args={"port": "COM9", "firmware": str(factory)},
            plan_only=False,
            on_log=None,
        )
    )

    # The strict gate passed (otherwise summary would be the refusal); the CLI
    # handler then ran and reached the (stubbed) flash boundary.
    assert called["flash"] is True
    assert "companion signed manifest" not in (result.summary or "")
