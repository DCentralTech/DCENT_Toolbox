"""Current signed schemas cannot fall through to legacy integrity-only media."""
import argparse
import json

import pytest

from dcent_toolbox.core import current_sd_install as current
from dcent_toolbox.core.sd_first_install import plan_sd_first_install


@pytest.mark.parametrize("schema", sorted(current.SCHEMAS))
def test_current_media_requires_expected_version_before_writer(tmp_path, schema):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(b"not a signed image")
    (tmp_path / "dcentos-sd.img.manifest.json").write_text(json.dumps({"schema": schema}))
    result = plan_sd_first_install("am2-s17plus", image, device="never-open", dry_run=False)
    assert result["sd_first_state"] == "payload_invalid"
    assert "--release-version" in result["message"]
    assert result["write_outcome"] == "not_attempted"


def test_declared_current_schema_cannot_downgrade_after_reader_failure(tmp_path):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(b"not a signed image")
    (tmp_path / "dcentos-sd.img.manifest.json").write_text(json.dumps({"schema": current.current_native_release.SCHEMA}))
    result = plan_sd_first_install("am2-s17plus", image, device="never-open", dry_run=False,
                                   release_version="0.9.0")
    assert result["sd_first_state"] == "payload_invalid"
    assert result["write_outcome"] == "not_attempted"


def test_explicit_release_version_refuses_historical_manifest(tmp_path):
    image = tmp_path / "dcentos-sd.img"
    (tmp_path / "dcentos-sd.img.manifest.json").write_text('{"schema":"dcentos.native_zynq_sd_card.v1"}')
    with pytest.raises(ValueError, match="signed current-media"):
        current.inspect_current_sd_install(image, "am2-s17plus", version="0.9.0")


def test_sd_install_parser_exposes_expected_release_identity():
    from dcent_toolbox.cli.commands import sdcard
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(["sdcard", "install", "--board-target", "am2-t17e", "--payload", "card.img",
                             "--release-version", "0.9.0", "--release-channel", "beta", "--dry-run"])
    assert args.release_version == "0.9.0"
    assert args.release_channel == "beta"


@pytest.mark.parametrize("config", ['[mining]\nenabled=true\n', '[mining', 'mining="bad"\n', ''])
def test_first_install_configuration_must_parse_and_start_idle(tmp_path, config):
    from dcent_toolbox.core.am2_install_entry import _validate_config_and_recovery
    image, settings = tmp_path / "recovery.img", tmp_path / "config.toml"
    image.write_bytes(b"test recovery")
    settings.write_text(config)
    with pytest.raises(ValueError):
        _validate_config_and_recovery(image, None, settings)
