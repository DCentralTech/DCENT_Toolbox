"""The reconciled B1/B2/B6 first-boot contract below public signed artifact intake."""
import hashlib
import json

import pytest

from dcent_toolbox.core import current_sd_first_boot as first

POOL = json.dumps({"pools": [{"url": "stratum+tcp://example.invalid:3333", "user": "fixture", "pass": "x"}]}).encode()
DEFAULT = (b'[mining]\nenabled=true\nmodel="s9"\npassthrough=false\n[pool]\nurl=""\nworker=""\n'
           b'[hash_on_disconnect]\nenabled=false\n[thermal]\nfan_max_pwm=30\n')


def public_observation(target, version, channel, recipe, default):
    digest = hashlib.sha256(default).hexdigest()
    return {"release_authentication_verified": True, "independent_boot_and_root_verified": True,
            "runtime_manifest": {"manifest_profile": "dcentos-runtime-image/v2", "board_target": target,
                                 "version": version, "channel": channel, "hardware_recipe": recipe,
                                 "first_boot_config_sha256": digest, "settings_default_sha256": digest}}


@pytest.mark.parametrize("target,recipe,accepted", [
    ("am1-s9", "board-default", True), ("am2-s19", "board-default", True),
    ("am1-t9plus", "board-default", False), ("am1-s9", "am2-s19j-xil25-loki", False),
    ("am2-s19j", "board-default", False), ("am2-s19j", "am2-s19j-xil25-loki", True),
    ("am2-s19", "am2-s19j-xil25-loki", False),
])
def test_exact_family_and_recipe(monkeypatch, target, recipe, accepted):
    if not hasattr(first, "A7_FIRST_BOOT_CONTRACTS") or not hasattr(first, "_a7_starter"):
        pytest.skip("requires unmerged cross-lane toolbox-safety/current_sd_first_boot.py patch (_a7_starter/A7_FIRST_BOOT_CONTRACTS)")
    version, channel = "0.11.0", "beta"
    monkeypatch.setattr(first, "A7_FIRST_BOOT_CONTRACTS", {})
    model = {"am2-s19": b"s19", "am2-s19j": b"s19jpro"}.get(target, b"s9")
    default = DEFAULT.replace(b'model="s9"', b'model="' + model + b'"')
    evidence = public_observation(target, version, channel, recipe, default)
    if not accepted:
        with pytest.raises(ValueError, match="release binding"):
            first._a7_starter(evidence, target, version, channel, default)
        return
    selected = first._a7_starter(evidence, target, version, channel, default)
    assert selected.registry_key == (version, target, channel, recipe)
    assert selected.registry_key not in first.A7_FIRST_BOOT_CONTRACTS
    data, count, _ = first._pool_config(default, POOL, "vnish", signed_version=version, a7_starter=selected)
    assert count == 1 and b'worker="fixture"' in data.replace(b" ", b"")
    with pytest.raises(ValueError, match="release binding"):
        first._pool_config(default, POOL, "vnish", signed_version="0.10.0", a7_starter=selected)


@pytest.mark.parametrize("changed", [
    DEFAULT.replace(b'model="s9"', b'model="t15"'),
    DEFAULT.replace(b'passthrough=false', b'passthrough=true'),
    DEFAULT.replace(b'url=""', b'url="preset"'),
])
def test_signed_am1_starter_retains_exact_family_policy(changed):
    if not hasattr(first, "_a7_starter"):
        pytest.skip("requires unmerged cross-lane toolbox-safety/current_sd_first_boot.py patch (_a7_starter)")
    evidence = public_observation("am1-s9", "0.11.0", "beta", "board-default", changed)
    selected = first._a7_starter(evidence, "am1-s9", "0.11.0", "beta", changed)
    with pytest.raises(ValueError):
        first._pool_config(changed, POOL, "vnish", a7_starter=selected)


@pytest.mark.parametrize("condition", ["absent", "incomplete", "reset-drift", "qualified"])
def test_specialized_s19j_registry(monkeypatch, condition):
    from dcent_toolbox.core import native_sd_first_boot_contract as policy

    target, version, channel, recipe = "am2-s19j", "0.11.0", "beta", "am2-s19j-xil25-loki"
    observation = public_observation(target, version, channel, recipe, DEFAULT)
    starter = observation["runtime_manifest"]["first_boot_config_sha256"]
    roles = {"factory_default": {"bytes": len(DEFAULT), "sha256": starter},
             "pool_consumer": {"bytes": 23, "sha256": "4" * 64}}
    if condition == "incomplete":
        roles.pop("pool_consumer")
    elif condition == "reset-drift":
        observation["runtime_manifest"]["settings_default_sha256"] = "3" * 64
    pins = {} if condition == "absent" else {(version, target, channel, recipe): roles}
    monkeypatch.setattr(policy, "A7_FIRST_BOOT_CONTRACTS", pins)
    if condition == "qualified":
        assert policy.media_starter_digest(observation, target, version, channel) == starter
    else:
        with pytest.raises(ValueError):
            policy.media_starter_digest(observation, target, version, channel)
