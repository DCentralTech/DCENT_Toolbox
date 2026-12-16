"""B6 manifest and configuration parsers joined to both proposed B2 consumers."""
from hashlib import sha256
import json

import pytest

from dcent_toolbox.core import signed_runtime_image as runtime
from dcent_toolbox.core.am2_first_install_policy import LOKI, STARTER, verified_starter
from dcent_toolbox.core.am2_sd_operating_policy import AIR, starter_digest, verify_starter_bytes


CONFIG = (b'[mining]\nenabled=true\n[pool]\nurl=""\nworker=""\n'
          b'[thermal]\nfan_max_pwm=30\n[hash_on_disconnect]\nenabled=false\n')
RESET = CONFIG + b"# reset role\n"


def parsed_roles(target, channel="beta", recipe="board-default", omit=None):
    if not hasattr(runtime, "a7_config_digest"):
        pytest.skip("signed_runtime_image v2 A7 role support requires integration branch")
    document = dict(manifest_profile="dcentos-runtime-image/v2", board_target=target,
                    channel=channel, version="0.11.0", daemon_sha256="2" * 64, daemon_size=8,
                    hardware_recipe=recipe, first_boot_config_sha256=runtime.a7_config_digest(CONFIG),
                    settings_default_sha256=runtime.a7_config_digest(RESET))
    if omit is not None:
        del document[omit]
    raw = json.dumps(document).encode()
    return runtime.manifest_document(raw), runtime.required_files(raw)


@pytest.mark.parametrize("target", sorted(AIR))
def test_all_air_starter_roles_reach_the_sd_consumer(target):
    parsed, files = parsed_roles(target)
    assert runtime.FIRST_BOOT_CONFIG in files and runtime.SETTINGS_DEFAULT in files
    assert parsed["first_boot_config_sha256"] != parsed["settings_default_sha256"]
    # These two fields represent upstream verified custody for this component test.
    checked = dict(runtime_manifest=parsed, release_authentication_verified=True,
                   independent_boot_and_root_verified=True)
    expected = starter_digest(checked, target, parsed["version"], parsed["channel"])
    assert expected == sha256(CONFIG).hexdigest()
    assert verify_starter_bytes(CONFIG, expected)
    with pytest.raises(ValueError, match="digest differs"):
        verify_starter_bytes(RESET, expected)


@pytest.mark.parametrize("target", sorted(AIR))
def test_air_starter_digest_and_bytes_policy_standalone(target):
    manifest = dict(
        manifest_profile="dcentos-runtime-image/v2",
        board_target=target,
        channel="beta",
        version="0.11.0",
        hardware_recipe="board-default",
        first_boot_config_sha256=sha256(CONFIG).hexdigest(),
        settings_default_sha256=sha256(RESET).hexdigest(),
    )
    checked = dict(
        runtime_manifest=manifest,
        release_authentication_verified=True,
        independent_boot_and_root_verified=True,
    )
    expected = starter_digest(checked, target, "0.11.0", "beta")
    assert expected == sha256(CONFIG).hexdigest()
    assert verify_starter_bytes(CONFIG, expected) is True
    assert verify_starter_bytes(CONFIG, None) is False
    with pytest.raises(ValueError, match="digest differs"):
        verify_starter_bytes(RESET, expected)


def test_loki_first_install_reader_joins_the_same_starter_role():
    parsed, files = parsed_roles("am2-s19j", recipe=LOKI)
    assert runtime.first_boot_path(parsed) == runtime.XIL_CONFIG == STARTER
    assert STARTER in files and runtime.SETTINGS_DEFAULT in files
    assert verified_starter(parsed, {STARTER: CONFIG}, LOKI) == CONFIG
    with pytest.raises(ValueError, match="starter differ"):
        verified_starter(parsed, {STARTER: RESET}, LOKI)


@pytest.mark.parametrize("missing", ["first_boot_config_sha256", "settings_default_sha256"])
def test_both_declared_v2_roles_are_mandatory(missing):
    with pytest.raises(runtime.ManifestError):
        parsed_roles("am2-s19pro", omit=missing)


@pytest.mark.parametrize("channel", ["experimental", "lab-preview"])
def test_plain_b2_release_does_not_gain_trial_channel_authority(channel):
    with pytest.raises(runtime.ManifestError):
        parsed_roles("am2-s19pro", channel=channel)
    with pytest.raises(runtime.ManifestError):
        parsed_roles("am2-s19j", channel=channel, recipe=LOKI)
