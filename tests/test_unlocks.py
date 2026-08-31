"""Tests for unlock package builders — no network required."""

import io
import tarfile

from dcent_toolbox.unlocks.payload_builder import build_tar_gz, build_runme_tar
from dcent_toolbox.unlocks.signature_bypass import build_signature_bypass, build_july2019_bypass
from dcent_toolbox.unlocks.ssh_enabler import build_ssh_enabler
from dcent_toolbox.unlocks.api_enabler import build_api_enabler
from dcent_toolbox.unlocks.custom_payload import build_custom_payload


def _extract_tar(data: bytes) -> dict[str, str]:
    """Extract tar.gz bytes into {filename: content} dict."""
    buf = io.BytesIO(data)
    result = {}
    with tarfile.open(fileobj=buf, mode="r:gz") as tar:
        for member in tar.getmembers():
            f = tar.extractfile(member)
            if f:
                result[member.name] = f.read().decode("utf-8")
    return result


def test_build_tar_gz():
    data = build_tar_gz({"test.txt": ("hello world", 0o644)})
    assert len(data) > 0
    files = _extract_tar(data)
    assert "test.txt" in files
    assert files["test.txt"] == "hello world"


def test_build_runme_tar():
    data = build_runme_tar("echo test", name="test-payload")
    files = _extract_tar(data)
    assert "ubi_info" in files
    assert "runme.sh" in files
    assert "test-payload" in files["ubi_info"]
    assert "echo test" in files["runme.sh"]


def test_signature_bypass():
    data = build_signature_bypass()
    files = _extract_tar(data)
    assert "cgi-bin/upgrade.cgi" in files
    assert "cgi-bin/upgrade_clear.cgi" in files
    # Verify bypass runs runme.sh (the key bypass behavior)
    assert "runme.sh" in files["cgi-bin/upgrade.cgi"]
    # Verify ubi_info check is present (format validation)
    assert "ubi_info" in files["cgi-bin/upgrade.cgi"]
    # Verify NO RSA signature verification (the whole point)
    assert "openssl" not in files["cgi-bin/upgrade.cgi"]
    assert "bitmain-pub" not in files["cgi-bin/upgrade.cgi"]
    # Verify upgrade_clear uses reset_conf instead of reboot
    assert "reset_conf.cgi" in files["cgi-bin/upgrade_clear.cgi"]
    assert "reboot.cgi" not in files["cgi-bin/upgrade_clear.cgi"]
    # Verify upgrade_clear only preserves MAC (not full config)
    assert "/config/mac" in files["cgi-bin/upgrade_clear.cgi"]


def test_july2019_bypass():
    data = build_july2019_bypass()
    files = _extract_tar(data)
    # Must contain all 5 files
    assert "ubi_info" in files
    assert "runme.sh" in files
    assert "dcent_upgrade.cgi" in files
    assert "dcent_upgrade_clear.cgi" in files
    assert "dcent_check.cgi" in files
    # ubi_info must contain the payload name
    assert "dcent-sig-patcher" in files["ubi_info"]
    # runme.sh must find CGI dir and replace upgrade.cgi
    assert "/www/pages/cgi-bin" in files["runme.sh"]
    assert "upgrade.cgi" in files["runme.sh"]
    assert "dcent_upgrade.cgi" in files["runme.sh"]
    # Replacement CGI must be signature-free
    assert "openssl" not in files["dcent_upgrade.cgi"]
    assert "bitmain-pub" not in files["dcent_upgrade.cgi"]
    assert "runme.sh" in files["dcent_upgrade.cgi"]
    # Check CGI must return "ok" pattern
    assert "pattern_test_file" in files["dcent_check.cgi"]
    # upgrade_clear must use reset_conf
    assert "reset_conf.cgi" in files["dcent_upgrade_clear.cgi"]


def test_ssh_enabler():
    data = build_ssh_enabler()
    files = _extract_tar(data)
    assert "runme.sh" in files
    assert "ubi_info" in files
    assert "dropbear" in files["runme.sh"]
    assert "ssh-enabler" in files["ubi_info"]


def test_api_enabler():
    data = build_api_enabler()
    files = _extract_tar(data)
    assert "runme.sh" in files
    assert "api-listen" in files["runme.sh"]
    assert "4028" in files["runme.sh"]


def test_custom_payload():
    script = "#!/bin/sh\necho hello > /tmp/test"
    data = build_custom_payload(script, name="my-payload")
    files = _extract_tar(data)
    assert "runme.sh" in files
    assert files["runme.sh"] == script
    assert "my-payload" in files["ubi_info"]
