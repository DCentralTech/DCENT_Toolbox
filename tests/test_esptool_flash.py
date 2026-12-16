import hashlib
import json

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.transport import esptool_flash


def _write_dcentaxe_bundle(
    tmp_path,
    *,
    board_target="bitaxe-hex-supra",
    device_model="suprahex",
    sign=False,
):
    factory = tmp_path / f"dcentaxe-{board_target}-0.3.0-factory.bin"
    update = tmp_path / f"dcentaxe-{board_target}-0.3.0-update.bin"
    manifest = tmp_path / f"dcentaxe-{board_target}-0.3.0-manifest.json"
    bootloader = b"\xE9\x01" + b"B" * 4094
    partition_table = b"P" * 3072
    ota_data = b"O" * 8192
    update_bytes = b"\xE9\x01" + b"\x00" * 65534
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
    payload = {
        "schema": 1,
        "product": "DCENT_axe",
        "family": "bitaxe",
        "packageType": "esp32-factory-and-ota-bundle",
        "boardTarget": board_target,
        "deviceModel": device_model,
        "version": "0.3.0",
        "ota": {
            "appPartition": "ota_0",
            "slotSize": 3145728,
            "updateFitsSlot": True,
        },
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
            {
                "name": "factory",
                "path": factory.name,
                "size": factory.stat().st_size,
                "sha256": factory_sha,
            },
            {
                "name": "update",
                "path": update.name,
                "size": update.stat().st_size,
                "sha256": update_sha,
            },
            {
                "name": "manifest",
                "path": manifest.name,
            },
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
        payload.update(
            {
                "signatureAlgorithm": "ed25519",
                "otaSignatureAlgorithm": "ed25519",
                "keyId": "test-key",
                "otaKeyId": "test-key",
                "signature": private_key.sign(bundle_message).hex(),
                "otaSignature": private_key.sign(ota_message).hex(),
            }
        )
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    return factory, update, manifest, public_hex


class _FakeStdout:
    def __init__(self, lines):
        self._lines = [line.encode() for line in lines] + [b""]

    async def readline(self):
        return self._lines.pop(0)


class _FakeProcess:
    def __init__(self, lines, returncode=0):
        self.stdout = _FakeStdout(lines)
        self.returncode = returncode

    async def wait(self):
        return None


def test_espflash_success_reports_write_not_verified_flash(monkeypatch):
    async def run_case():
        progress = []
        ok, message = await esptool_flash._flash_espflash(
            "COM9",
            "dcentaxe.elf",
            460800,
            False,
            None,
            lambda pct, msg: progress.append((pct, msg)),
        )

        assert ok is True
        assert "Firmware image written via espflash" in message
        assert "proof pending" in message
        assert "successfully" not in message.lower()
        assert progress[-1] == (100, "Firmware image written; boot verification pending")
        assert all(msg != "Flash complete!" for _, msg in progress)

    async def fake_create_subprocess_exec(*args, **kwargs):
        return _FakeProcess(["[====>          ] 10/20"])

    monkeypatch.setattr(esptool_flash.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    esptool_flash.asyncio.run(run_case())


def test_espflash_bin_uses_write_bin_and_manifest_offset_zero(monkeypatch, tmp_path):
    factory, _update, _manifest, public_hex = _write_dcentaxe_bundle(tmp_path, sign=True)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    commands = []

    async def run_case():
        ok, message = await esptool_flash._flash_espflash(
            "COM9",
            str(factory),
            460800,
            False,
            None,
            None,
        )
        assert ok is True
        assert "Firmware image written via espflash" in message

    async def fake_create_subprocess_exec(*args, **kwargs):
        commands.append(args)
        return _FakeProcess(["[====>          ] 10/20"])

    monkeypatch.setattr(esptool_flash.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    esptool_flash.asyncio.run(run_case())

    assert len(commands) == 1
    cmd = commands[0]
    assert cmd[:2] == ("espflash", "write-bin")
    assert "0x0" in cmd
    assert "flash" not in cmd[:2]


def test_esptool_success_reports_write_not_verified_flash(monkeypatch, tmp_path):
    firmware = tmp_path / "dcentaxe.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    async def run_case():
        progress = []
        ok, message = await esptool_flash._flash_esptool(
            "COM9",
            str(firmware),
            460800,
            False,
            lambda pct, msg: progress.append((pct, msg)),
        )

        assert ok is True
        assert "Firmware image written via esptool" in message
        assert "proof pending" in message
        assert "successfully" not in message.lower()
        assert progress[-1] == (100, "Firmware image written; boot verification pending")
        assert all(msg != "Flash complete!" for _, msg in progress)

    async def fake_create_subprocess_exec(*args, **kwargs):
        return _FakeProcess(["Writing at 0x00020000... (100 %)"])

    monkeypatch.setattr(esptool_flash.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    esptool_flash.asyncio.run(run_case())


def test_esptool_fallback_writes_dcentaxe_factory_at_manifest_offset_zero(monkeypatch, tmp_path):
    factory, _update, _manifest, public_hex = _write_dcentaxe_bundle(tmp_path, sign=True)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    commands = []

    async def run_case():
        ok, message = await esptool_flash._flash_esptool(
            "COM9",
            str(factory),
            460800,
            False,
            None,
        )
        assert ok is True
        assert "Firmware image written via esptool" in message

    async def fake_create_subprocess_exec(*args, **kwargs):
        commands.append(args)
        return _FakeProcess(["Writing at 0x00000000... (100 %)"])

    monkeypatch.setattr(esptool_flash.asyncio, "create_subprocess_exec", fake_create_subprocess_exec)
    esptool_flash.asyncio.run(run_case())

    assert len(commands) == 1
    write_cmd = commands[0]
    assert "write_flash" in write_cmd
    offset_index = write_cmd.index("write_flash") + 1
    assert write_cmd[offset_index] == "0x0"


def test_legacy_v1_web_upload_timeout_is_not_success(monkeypatch, tmp_path, capsys):
    import dcent_toolbox_v1

    class TimeoutError(Exception):
        pass

    class FakeRequests:
        class exceptions:
            Timeout = TimeoutError
            ConnectionError = ConnectionError

        @staticmethod
        def post(*args, **kwargs):
            raise TimeoutError()

    payload = tmp_path / "payload.tar.gz"
    payload.write_bytes(b"payload")

    monkeypatch.setattr(dcent_toolbox_v1, "HAS_REQUESTS", True)
    monkeypatch.setattr(dcent_toolbox_v1, "requests", FakeRequests, raising=False)
    monkeypatch.setattr(dcent_toolbox_v1, "HTTPDigestAuth", lambda *args, **kwargs: object(), raising=False)

    assert dcent_toolbox_v1.web_upload("192.0.2.10", payload) is False

    output = capsys.readouterr().out
    assert "state unknown" in output
    assert "not treating as success" in output


# ---------------------------------------------------------------------------
# Flash CLI command — structured output coverage
# ---------------------------------------------------------------------------


def test_proof_ladder_state_maps_uploaded_transfer_to_upload_accepted():
    from dcent_toolbox.cli.commands import flash

    # Web upload accepted → upload_accepted (existing behavior)
    assert flash._proof_ladder_state_for_flash(
        flash.FLASH_STATE_VERIFICATION_PENDING,
        flash.TRANSFER_STATE_ACCEPTED,
    ) == "upload_accepted"

    # USB serial uploaded → upload_accepted (new). Both terms describe the same
    # canonical ladder state: image landed on device, boot/app-valid unproven.
    assert flash._proof_ladder_state_for_flash(
        flash.FLASH_STATE_COMPLETED,
        flash.TRANSFER_STATE_UPLOADED,
    ) == "upload_accepted"

    # Failed transfer keeps the failure ladder term
    assert flash._proof_ladder_state_for_flash(
        flash.FLASH_STATE_FAILED,
        flash.TRANSFER_STATE_FAILED,
    ) == "failed"

    # Dry-run ladder term passes through.
    assert flash._proof_ladder_state_for_flash(
        flash.FLASH_STATE_DRY_RUN_READY,
        flash.TRANSFER_STATE_NOT_STARTED,
    ) == "dry_run_ready"


def test_usb_flash_completion_row_success_says_upload_accepted_not_device_online():
    from dcent_toolbox.cli.commands import flash

    row = flash._usb_flash_completion_row(
        port="COM9",
        firmware_name="dcentaxe.bin",
        image_type="app",
        success=True,
        detail="Firmware image written via esptool; boot verification pending",
    )

    assert row["target"] == "COM9"
    assert row["operation"] == "usb_serial"
    assert row["firmware"] == "dcentaxe.bin"
    assert row["image_type"] == "app"
    assert row["success"] is True
    assert row["flash_state"] == "completed"
    assert row["transfer_state"] == "uploaded"
    assert row["verification_state"] == "not_attempted"
    # Crucial — USB serial success must NOT claim device-online or any
    # boot-level proof. Only `upload_accepted` is honest.
    assert row["proof_ladder_state"] == "upload_accepted"
    assert row["confirmation_state"] == "acknowledged_yes"
    assert "boot verification pending" in row["detail"]


def test_usb_flash_completion_row_failure_says_failed():
    from dcent_toolbox.cli.commands import flash

    row = flash._usb_flash_completion_row(
        port="COM9",
        firmware_name="dcentaxe.bin",
        image_type="app",
        success=False,
        detail="esptool exited with code 1",
    )

    assert row["success"] is False
    assert row["flash_state"] == "failed"
    assert row["transfer_state"] == "failed"
    assert row["proof_ladder_state"] == "failed"


def test_usb_flash_dry_run_validates_dcentaxe_factory_manifest(tmp_path, capsys, monkeypatch):
    import argparse
    from dcent_toolbox.cli.commands import flash

    factory, _update, _manifest, public_hex = _write_dcentaxe_bundle(tmp_path, sign=True)
    monkeypatch.setenv("DCENT_OTA_PUBLIC_KEY_HEX", public_hex)
    args = argparse.Namespace(
        firmware=str(factory),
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
    )

    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=True)

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["flash_state"] == "dry_run_ready"
    assert "boardTarget=bitaxe-hex-supra" in row["detail"]
    assert "deviceModel=suprahex" in row["detail"]


def test_usb_flash_rejects_dcentaxe_factory_without_signature_key(tmp_path, capsys):
    import argparse
    from dcent_toolbox.cli.commands import flash

    factory, _update, _manifest, _public_hex = _write_dcentaxe_bundle(tmp_path, sign=True)
    args = argparse.Namespace(
        firmware=str(factory),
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
    )

    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=True)

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert "Signed DCENT_axe manifest requires DCENT_OTA_PUBLIC_KEY_HEX" in row["detail"]


def test_usb_flash_rejects_dcentaxe_update_payload(tmp_path, capsys):
    import argparse
    from dcent_toolbox.cli.commands import flash

    _factory, update, _manifest, _public_hex = _write_dcentaxe_bundle(tmp_path)
    args = argparse.Namespace(
        firmware=str(update),
        output_format="json",
        yes=False,
        dry_run=True,
        serial="COM9",
        list_ports=False,
        baud=460800,
        erase=True,
        reset=False,
        partition_table=None,
        password=None,
        concurrency=1,
    )

    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=True)

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert "Refusing USB serial flash of an OTA update image" in row["detail"]


def test_usb_flash_emits_structured_json_row_on_success(monkeypatch, tmp_path, capsys):
    """Post-confirmation USB flash success must emit a structured JSON row.

    Before this test was added, the code printed `[green bold]Success:[/green
    bold] {result_msg}` to console even with `--output-format json -y`, leaving
    automation with no machine-readable result.
    """
    import argparse
    from dcent_toolbox.cli.commands import flash

    firmware = tmp_path / "dcentaxe.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    async def fake_usb_flash(*args, **kwargs):
        return True, "Firmware image written via esptool; boot verification pending"

    monkeypatch.setattr(
        "dcent_toolbox.transport.esptool_flash.usb_flash",
        fake_usb_flash,
    )
    # Skip the validate_esp32_binary deep inspection — the fixture is too
    # small to look like a real partition table; we only care about the
    # CLI plumbing path.
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "ESP32 .bin image (4096 bytes)"),
    )

    # A bare/unsigned ESP bin with no companion signed manifest is now
    # FAIL-CLOSED; the explicit lab override is required to flash it.
    args = argparse.Namespace(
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
    )

    flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=False)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "results" in payload
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["target"] == "COM9"
    assert row["operation"] == "usb_serial"
    assert row["success"] is True
    assert row["flash_state"] == "completed"
    assert row["transfer_state"] == "uploaded"
    assert row["proof_ladder_state"] == "upload_accepted"
    assert row["confirmation_state"] == "acknowledged_yes"


def test_usb_flash_emits_structured_csv_row_on_failure(monkeypatch, tmp_path, capsys):
    import argparse
    from dcent_toolbox.cli.commands import flash

    firmware = tmp_path / "dcentaxe.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    async def fake_usb_flash(*args, **kwargs):
        return False, "esptool exited with code 1"

    monkeypatch.setattr(
        "dcent_toolbox.transport.esptool_flash.usb_flash",
        fake_usb_flash,
    )
    monkeypatch.setattr(
        "dcent_toolbox.core.firmware_validator.validate_esp32_binary",
        lambda path: (True, "ESP32 .bin image (4096 bytes)"),
    )

    # Bare/unsigned ESP bin is FAIL-CLOSED; the lab override is required for the
    # esptool-write-failure plumbing this test exercises.
    args = argparse.Namespace(
        firmware=str(firmware),
        output_format="csv",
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
    )

    flash._usb_flash(flash.Console(), args, "COM9", fmt="csv", dry_run=False)

    out = capsys.readouterr().out
    # CSV must have a header and one data row
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 2
    header = lines[0]
    row = lines[1]
    assert "flash_state" in header
    assert "proof_ladder_state" in header
    assert "failed" in row
    assert "esptool exited with code 1" in row
