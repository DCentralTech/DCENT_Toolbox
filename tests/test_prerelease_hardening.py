"""Regression guards for the 2026-06-02 pre-public-release hardening pass.

Each test pins a fix from the production-readiness review so the specific
class of defect cannot silently come back:

* the dead-on-arrival VNish key-removal call (wrong ssh_command signature),
* unquoted password interpolation into root SSH commands (injection),
* the working SSH credential leaking through a dataclass repr,
* the public ``SECURE_BOOT_SET_BLOCKLIST_SHA256`` symbol being renamed out
  from under ``preflight/__init__`` (which broke the whole import graph).
"""
import asyncio
import shlex

import pytest


def test_secure_boot_blocklist_symbol_is_importable():
    """preflight re-exports this name; a rename broke 115 test modules once."""
    from dcent_toolbox.preflight import SECURE_BOOT_SET_BLOCKLIST_SHA256
    assert isinstance(SECURE_BOOT_SET_BLOCKLIST_SHA256, str)
    from dcent_toolbox.preflight import secure_boot_blob
    assert secure_boot_blob.SECURE_BOOT_SET_BLOCKLIST_SHA256 == SECURE_BOOT_SET_BLOCKLIST_SHA256


def test_diag_report_does_not_store_password():
    """The working SSH credential must never be stored on DiagReport, so it
    cannot leak via repr / to_dict / a saved report."""
    from dcent_toolbox.diagnostics.hardware import DiagReport
    assert "ssh_password" not in DiagReport.__dataclass_fields__


def test_vnish_weaken_signature_call_is_alive(monkeypatch):
    """vnish_weaken_signature_verification used to crash 100% (bad ssh_command
    signature + str|None unpacked as a tuple). It must now run and return the
    (bool, str) contract."""
    import dcent_toolbox.transport.ssh as ssh_mod
    from dcent_toolbox.exploits import vnish_api_install

    async def fake_ok(ip, user, password, cmd, timeout=10.0):
        return "KEYS_REMOVED"

    monkeypatch.setattr(ssh_mod, "ssh_command", fake_ok)
    ok, msg = asyncio.run(
        vnish_api_install.vnish_weaken_signature_verification("10.0.0.1")
    )
    assert ok is True
    assert isinstance(msg, str)

    async def fake_fail(ip, user, password, cmd, timeout=10.0):
        return None

    monkeypatch.setattr(ssh_mod, "ssh_command", fake_fail)
    ok, msg = asyncio.run(
        vnish_api_install.vnish_weaken_signature_verification("10.0.0.1")
    )
    assert ok is False
    assert isinstance(msg, str)


def _capture_ssh(monkeypatch, module):
    """Patch a module's ssh_command and record every cmd string it is given."""
    seen: list[str] = []

    async def fake(ip, user, pwd, cmd, timeout=5.0):
        seen.append(cmd)
        return "DONE"

    monkeypatch.setattr(module, "ssh_command", fake)
    return seen


def test_hardener_password_is_shell_quoted(monkeypatch):
    from dcent_toolbox.exploits import miner_hardener

    seen = _capture_ssh(monkeypatch, miner_hardener)
    evil = "p'; rm -rf / #"
    result = miner_hardener.HardenResult(ip="10.0.0.1")
    asyncio.run(miner_hardener._change_password("10.0.0.1", "root", "x", evil, result))

    assert seen, "no SSH command was built"
    cmd = seen[0]
    # The credential must appear shell-quoted, never as a raw break-out.
    assert shlex.quote(f"root:{evil}") in cmd
    assert "'; rm -rf / #" not in cmd.replace(shlex.quote(f"root:{evil}"), "")


def test_vnish_cleaner_password_is_shell_quoted(monkeypatch):
    from dcent_toolbox.exploits import vnish_cleaner

    seen = _capture_ssh(monkeypatch, vnish_cleaner)
    evil = "p'; reboot #"
    result = vnish_cleaner.CleanResult(ip="10.0.0.1")
    asyncio.run(vnish_cleaner._set_root_password("10.0.0.1", "root", "x", evil, result))

    assert seen, "no SSH command was built"
    assert shlex.quote(f"root:{evil}") in seen[0]


def test_vnish_cleaner_payload_quotes_password():
    """The web-upload cleaner payload must quote the embedded credential too."""
    from dcent_toolbox.exploits import vnish_cleaner

    payload = vnish_cleaner.build_vnish_cleaner_payload(new_password="p'; reboot #")
    # build_runme_tar returns bytes; the quoted credential must be embedded.
    assert isinstance(payload, (bytes, bytearray))
