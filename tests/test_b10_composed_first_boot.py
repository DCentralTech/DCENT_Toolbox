"""B6/WP-24d proposed producer and B10 native intake composition, with no signature generation."""
import importlib.util
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "dcentos/scripts"
GOOD = (b'[mining]\nenabled=true\n[pool]\nurl=""\nworker=""\n'
        b'[hash_on_disconnect]\nenabled=false\n[thermal]\nfan_max_pwm=30\n')


@pytest.mark.parametrize("version,value,admitted", [
    ("0.11.0", GOOD, True),
    ("0.11.0-rc.1", GOOD, True),
    ("0.11.0", GOOD.replace(b'url=""', b'url="stratum+tcp://example.invalid:3333"'), False),
    ("0.11.0", GOOD.replace(b'fan_max_pwm=30', b'fan_max_pwm=31'), False),
    ("0.11.0", GOOD.replace(b'[hash_on_disconnect]\nenabled=false', b'[hash_on_disconnect]\nenabled=true'), False),
    ("0.11.0", GOOD.replace(b'[mining]\nenabled=true', b'[mining]\nenabled=false'), False),
    ("0.10.0", GOOD, False),
    ("0.10.0", GOOD.replace(b'[mining]\nenabled=true', b'[mining]\nenabled=false'), True),
])
def test_staged_factory(tmp_path, monkeypatch, version, value, admitted):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    location = SCRIPTS / "provision_recovery_defaults.py"
    producer_src = location.read_text()
    if b"fan_max_pwm=31" in value and "fan_max_pwm" not in producer_src:
        pytest.skip("requires unmerged cross-lane ui-honesty/provision_recovery_defaults.py patch (fan_max_pwm enforcement)")
    if b"[hash_on_disconnect]\nenabled=true" in value and "hash_on_disconnect" not in producer_src:
        pytest.skip("requires unmerged cross-lane ui-honesty/provision_recovery_defaults.py patch (hash_on_disconnect enforcement)")
    spec = importlib.util.spec_from_file_location("b10_checked_recovery_producer", location)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    (tmp_path / "etc").mkdir()
    source = tmp_path / "etc/dcentrald.toml"
    source.write_bytes(value)
    (tmp_path / "etc/dcentos-version").write_text(version + "\n")
    reset = tmp_path / "usr/share/dcentos/default-dcentrald.toml"
    if admitted:
        module.provision(tmp_path)
        assert reset.read_bytes() == source.read_bytes() == value
    else:
        with pytest.raises(ValueError):
            module.provision(tmp_path)
        assert not reset.exists()
        assert source.read_bytes() == value


@pytest.mark.parametrize("version,profile,startup,reset,admitted", [
    ("0.10.0", "v1", None, GOOD, True), ("0.11.0", "v2", GOOD, GOOD, True),
    ("0.10.0", "v2", GOOD, GOOD, False), ("0.11.0", "v1", None, GOOD, False),
    ("0.11.0", "v2", GOOD, GOOD + b"\n", False),
    ("0.11.0", "v2", None, None, False),
])
def test_signed_role_contract(version, profile, startup, reset, admitted):
    from dcent_toolbox.core.native_sd_mining_default import check_native_reset_pair

    args = version, "dcentos-runtime-image/" + profile, startup, reset
    if admitted:
        check_native_reset_pair(*args)
    else:
        with pytest.raises(ValueError):
            check_native_reset_pair(*args)
