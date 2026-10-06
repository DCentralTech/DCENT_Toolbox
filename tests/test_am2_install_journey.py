# SPDX-License-Identifier: GPL-3.0-only
"""Host/process model checks with real signatures; no target boot claim.

The structural ELF fixture exercises the production decoder and trust join.
Actual compiled-ELF capsule/transaction tests remain separately mandatory.
"""
import hashlib
import json
from pathlib import Path

import pytest

from dcent_toolbox.core import am2_install_journey as journey
from dcent_toolbox.core import signed_runtime_image as runtime
from dcent_toolbox.core.firstlight import tomllib
from tests.test_signed_runtime_image import fixture
from tests.test_am2_install_capture import Source


class RunningImage(Source):
    def __init__(self, expected, config):
        super().__init__()
        self.files.update({"/" + name: data for name, data in expected.items()})
        self.files.update({
            "/proc/sys/kernel/random/boot_id": b"22345678-1234-1234-1234-123456789abc",
            "/etc/dcentos/board_target": b"am2-s19j\n",
            "/data/dcentrald.toml": config,
            "/var/run/dcentrald-child.pid": b"123\n",
            "/proc/123/stat": b"123 (dcentrald) " + b" ".join([b"S"] + [b"0"] * 18 + [b"1000"] + [b"0"] * 4),
            "/proc/123/cmdline": b"/usr/local/bin/dcentrald\0--config\0/data/dcentrald.toml\0",
            "/proc/123/exe": expected[runtime.DAEMON],
        })
        self.change_after_parser = None

    def run(self, command, timeout=600):
        self.commands.append(command)
        if command.startswith("sha256sum "):
            path = command.split()[1]
            return 0, hashlib.sha256(self.files[path]).hexdigest() + "  " + path + "\n"
        assert command == "/usr/local/bin/dcentrald --check-firstlight-idle-config /data/dcentrald.toml"
        document = tomllib.loads(self.files["/data/dcentrald.toml"].decode())
        result = 0 if document.get("mining", {}).get("enabled") is False else 1
        if self.change_after_parser:
            self.change_after_parser(self)
        return result, ""


@pytest.fixture
def boot(fixture, monkeypatch):
    key, public, daemon, document = fixture
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    raw = json.dumps(document).encode()
    expected = {runtime.DAEMON: daemon, runtime.MANIFEST: raw, runtime.SIGNATURE: key.sign(raw)}
    config = b"[mining]\nenabled=false\n"
    original = journey.observe_install_source(Source(), "am2-s19jpro-zynq")
    peer = RunningImage(expected, config)
    return peer, original, expected, config, original["boot_id"]


def test_signed_image_process_join_has_truthful_scope(boot):
    result = journey.verify_installed_idle(*boot)
    assert result["state"] == "installed_idle_verified"
    assert result["board_target"] == "am2-s19j"
    assert result["boot_changed"] is True
    assert result["mining_enabled"] is False
    assert result["asic_census"] == result["work_test"] == "not_performed"
    assert result["physical_rails"] == "unmeasured"
    assert all("reboot" not in command and "fw_setenv" not in command for command in boot[0].commands)


@pytest.mark.parametrize("path,data", [
    ("/proc/device-tree/model", b"Antminer S17 Miner Control Board\0"),
    ("/proc/device-tree/compatible", b"xlnx,zynq-7000\0foreign\0"),
    ("/sys/class/net/eth0/address", b"02:00:00:00:00:02"),
    ("/proc/sys/kernel/random/boot_id", b"12345678-1234-1234-1234-123456789abc"),
    ("/etc/dcentos/board_target", b"am2-s19pro"),
    ("/" + runtime.MANIFEST, b"{}"),
    ("/" + runtime.SIGNATURE, b"x" * 64),
    ("/" + runtime.DAEMON, b"different executable"),
    ("/data/dcentrald.toml", b"[mining]\nenabled=true\n"),
    ("/var/run/dcentrald-child.pid", b"123 456"),
    ("/proc/123/cmdline", b"/usr/local/bin/dcentrald\0--config\0/another-config\0"),
    ("/proc/123/exe", b"same name different running binary"),
    ("/proc/123/stat", b"123 (dcentrald) Z " + b"0 " * 24),
])
def test_stale_foreign_or_incomplete_boot_never_verifies(boot, path, data):
    boot[0].files[path] = data
    with pytest.raises(ValueError):
        journey.verify_installed_idle(*boot)


@pytest.mark.parametrize("change", [
    lambda peer: peer.files.update({"/data/dcentrald.toml": b"[mining]\nenabled=true\n"}),
    lambda peer: peer.files.update({"/var/run/dcentrald-child.pid": b"456"}),
    lambda peer: peer.files.update({"/proc/123/stat": peer.files["/proc/123/stat"].replace(b"1000", b"2000")}),
    lambda peer: peer.files.update({"/proc/sys/kernel/random/boot_id": b"32345678-1234-1234-1234-123456789abc"}),
])
def test_actual_parser_interval_cannot_refresh_config_or_process_context(boot, change):
    boot[0].change_after_parser = change
    with pytest.raises(ValueError, match="changed during verification"):
        journey.verify_installed_idle(*boot)


def test_caller_supplied_unsigned_expected_metadata_is_not_authority(boot):
    boot[2][runtime.SIGNATURE] = bytes(64)
    boot[0].files["/" + runtime.SIGNATURE] = bytes(64)
    with pytest.raises(ValueError, match="signature"):
        journey.verify_installed_idle(*boot)
    assert not boot[0].commands


def test_signed_optional_default_is_joined_to_actual_installed_bytes(boot, fixture):
    key, _, _, document = fixture
    content = b"[mining]\nenabled=false\n"
    document["settings_default_sha256"] = runtime.settings_default_digest(content)
    raw = json.dumps(document).encode()
    boot[2].update({runtime.MANIFEST: raw, runtime.SIGNATURE: key.sign(raw), runtime.SETTINGS_DEFAULT: content})
    boot[0].files.update({"/" + name: data for name, data in boot[2].items()})
    assert journey.verify_installed_idle(*boot)["state"] == "installed_idle_verified"
    boot[0].files["/" + runtime.SETTINGS_DEFAULT] += b"# changed\n"
    with pytest.raises(ValueError, match="default differs"):
        journey.verify_installed_idle(*boot)


def test_complete_journey_refuses_unsigned_capsule_before_transport(tmp_path):
    class NoContact:
        def open(self): pytest.fail("unsigned capsule contacted target")
    capsule = tmp_path / "capsule"; capsule.write_bytes(b"plausible unsigned archive")
    with pytest.raises(ValueError, match="authenticated"):
        journey.execute_install_journey(capsule=capsule, artifact_dir=tmp_path / "backup",
            recovery_image=tmp_path / "recovery", recovery_sha256=None, config=tmp_path / "config",
            transport=NoContact(), session_path=tmp_path / "session", confirm=True)
    assert not (tmp_path / "backup").exists()


def test_reconnect_waits_for_new_key_activation_without_changing_credentials(boot, monkeypatch):
    import paramiko
    peer, original, *_ = boot
    peer.attempts = 0
    peer.key_filename = "retained-key"
    def opening():
        peer.attempts += 1
        assert peer.key_filename == "retained-key"
        if peer.attempts == 1:
            raise paramiko.AuthenticationException("old firmware still answers")
    peer.open = opening
    peer.close = lambda: None
    monkeypatch.setattr(journey.time, "sleep", lambda seconds: None)
    assert journey._wait_new_boot(peer, original, original["boot_id"], timeout=10) != original["boot_id"]
    assert peer.attempts == 2


def test_reconnect_foreign_host_key_is_an_immediate_refusal(boot):
    import paramiko
    peer, original, *_ = boot
    peer.attempts = 0
    class ForeignHost(paramiko.BadHostKeyException):
        def __init__(self): pass
    def opening():
        peer.attempts += 1
        raise ForeignHost()
    peer.open = opening
    peer.close = lambda: None
    with pytest.raises(ForeignHost):
        journey._wait_new_boot(peer, original, original["boot_id"], timeout=10)
    assert peer.attempts == 1


@pytest.fixture
def resume_credentials(tmp_path):
    from dcent_toolbox.core import am2_first_install_executor as ex
    session_path = tmp_path / "session.json"
    private, public = ex._recovery_client_key(session_path)
    session = {"recovery_client_key_path": str(private), "recovery_client_public_sha256": ex._sha(public)}
    class Credentials(ex.ParamikoAm2TargetTransport):
        def open(self):
            import paramiko
            self.attempts.append((self.password, self.key_filename, self.target_host, self.known_hosts))
            if self.fail_original and self.password == "explicit-original-password":
                raise paramiko.AuthenticationException("original firmware credential is no longer active")
        def close(self): pass
    peer = Credentials("192.0.2.10", tmp_path / "known_hosts", password="explicit-original-password")
    peer.attempts = []
    peer.fail_original = False
    return peer, session_path, session


def test_commit_only_resume_keeps_working_original_credential(resume_credentials):
    peer, path, session = resume_credentials
    journey._open_resume_observation(peer, path, session)
    assert peer.attempts == [("explicit-original-password", None, "192.0.2.10", peer.known_hosts)]


def test_lost_reboot_resume_uses_only_saved_key_with_same_host_pin(resume_credentials):
    peer, path, session = resume_credentials
    peer.fail_original = True
    journey._open_resume_observation(peer, path, session)
    assert peer.attempts == [("explicit-original-password", None, "192.0.2.10", peer.known_hosts),
                             (None, session["recovery_client_key_path"], "192.0.2.10", peer.known_hosts)]


def test_resume_unrelated_saved_key_refuses_before_second_authentication(resume_credentials, tmp_path):
    from dcent_toolbox.core import am2_first_install_executor as ex
    peer, path, session = resume_credentials
    peer.fail_original = True
    _, other_public = ex._recovery_client_key(tmp_path / "other.json")
    session["recovery_client_public_sha256"] = ex._sha(other_public)
    with pytest.raises(ValueError, match="key changed"):
        journey._open_resume_observation(peer, path, session)
    assert len(peer.attempts) == 1


def test_resume_host_key_mismatch_never_selects_saved_key(resume_credentials):
    import paramiko
    peer, path, session = resume_credentials
    class ForeignHost(paramiko.BadHostKeyException):
        def __init__(self): pass
    def opening():
        peer.attempts.append((peer.password, peer.key_filename))
        raise ForeignHost()
    peer.open = opening
    with pytest.raises(ForeignHost):
        journey._open_resume_observation(peer, path, session)
    assert peer.attempts == [("explicit-original-password", None)]
