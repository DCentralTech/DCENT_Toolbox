"""Exercise both local development overrides with an independent electrical decision."""
import hashlib
import importlib.util
from pathlib import Path

import pytest


@pytest.mark.parametrize("command", ["usb", "build-flash"])
@pytest.mark.parametrize("kind", ["raw", "elf"])
@pytest.mark.parametrize("decision", ["missing", "wrong-device", "correct"])
def test_raw_install_requires_both_acknowledgements(tmp_path, monkeypatch, capsys,
                                                    command, kind, decision):
    from dcent_toolbox.cli.commands import build_flash, flash
    from dcent_toolbox.transport import esptool_flash

    path = Path(__file__).with_name("test_esp_signed_flash_gate.py")
    spec = importlib.util.spec_from_file_location("b7_original_usb_fixtures", path)
    fixtures = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixtures)
    firmware = tmp_path / ("stock-axeos.bin" if kind == "raw" else "dcentaxe.elf")
    data = b"\xe9" + bytes(4095) if kind == "raw" else b"\x7fELF" + bytes(65536)
    firmware.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    device = "COM8" if decision == "wrong-device" else "COM9"
    token = f"ds-install-v2@{device}@unverified@unknown@usb-factory@{digest}"
    opts = dict(yes=True, accept_unsigned_esp_lab_only=kind == "raw", accept_elf_dev=kind == "elf",
                accept_ds4432u_risk=[] if decision == "missing" else [token])
    writes = []

    async def record(port, image, **kwargs):
        writes.append((port, Path(image).read_bytes(), kwargs.get("expected_digest")))
        return True, "Recorded USB write"

    monkeypatch.setattr(esptool_flash, "usb_flash", record)
    monkeypatch.setattr("dcent_toolbox.core.firmware_validator.validate_esp32_binary",
                        lambda path: (True, "synthetic ESP image"))
    fixtures._neutralize_post_flash_reset(monkeypatch)
    if command == "usb":
        args = fixtures._usb_args(firmware, dry_run=False, **opts)
        flash._usb_flash(flash.Console(), args, "COM9", fmt="json", dry_run=False)
    else:
        build_flash.run(fixtures._build_flash_args(firmware=firmware, **opts))
    out = capsys.readouterr()
    assert "DS4432U" in out.err + out.out
    if decision == "correct":
        assert writes == [("COM9", data, digest)]
        assert "WARNING" in out.err + out.out
    else:
        assert writes == []
