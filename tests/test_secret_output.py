"""SEC-1 (2026-06-02) — shared secret-output helpers.

Unit coverage for the redact_secret / write_password_file primitives the
credential commands (harden / password / unlock) route through.
"""

from __future__ import annotations

import argparse
import os
import stat

import pytest

from dcent_toolbox.cli.commands import _secret_output as secret_output
from dcent_toolbox.cli.commands._secret_output import (
    REDACTED_SENTINEL,
    SecretFilePermissionError,
    add_secret_output_args,
    redact_secret,
    show_secrets_enabled,
    write_password_file,
)


# ---------------------------------------------------------------------------
# redact_secret
# ---------------------------------------------------------------------------


def test_redact_secret_hides_by_default():
    assert redact_secret("hunter2", show=False) == REDACTED_SENTINEL


def test_redact_secret_shows_when_opted_in():
    assert redact_secret("hunter2", show=True) == "hunter2"


def test_redact_secret_passthrough_empty():
    # Nothing to hide → no sentinel (avoids ambiguity with "no secret").
    assert redact_secret("", show=False) == ""
    assert redact_secret("", show=True) == ""


# ---------------------------------------------------------------------------
# show_secrets_enabled
# ---------------------------------------------------------------------------


def test_show_secrets_enabled_reads_flag():
    assert show_secrets_enabled(argparse.Namespace(show_secrets=True)) is True
    assert show_secrets_enabled(argparse.Namespace(show_secrets=False)) is False


def test_show_secrets_enabled_defaults_false_when_missing():
    assert show_secrets_enabled(argparse.Namespace()) is False


# ---------------------------------------------------------------------------
# add_secret_output_args
# ---------------------------------------------------------------------------


def test_add_secret_output_args_registers_both_flags():
    parser = argparse.ArgumentParser()
    add_secret_output_args(parser)
    ns = parser.parse_args(["--password-out", "/tmp/x", "--show-secrets"])
    assert ns.password_out == "/tmp/x"
    assert ns.show_secrets is True


def test_add_secret_output_args_defaults():
    parser = argparse.ArgumentParser()
    add_secret_output_args(parser)
    ns = parser.parse_args([])
    assert ns.password_out is None
    assert ns.show_secrets is False


# ---------------------------------------------------------------------------
# write_password_file
# ---------------------------------------------------------------------------


def test_write_password_file_writes_payload(tmp_path):
    target = tmp_path / "secrets.txt"
    written = write_password_file(target, "ip\tssh\troot:pw\n")
    assert written.read_text() == "ip\tssh\troot:pw\n"


def test_write_password_file_is_0600_on_posix(tmp_path):
    target = tmp_path / "secrets.txt"
    write_password_file(target, "x")
    mode = stat.S_IMODE(os.stat(target).st_mode)
    if os.name == "posix":
        assert mode == 0o600, oct(mode)
    else:
        # Windows hardens the DACL separately; just assert the file exists and
        # remains owner-readable through the current process.
        assert os.access(target, os.R_OK)


def test_write_password_file_truncates_existing(tmp_path):
    target = tmp_path / "secrets.txt"
    target.write_text("OLD CONTENT THAT MUST NOT SURVIVE")
    write_password_file(target, "new")
    assert target.read_text() == "new"


def test_write_password_file_creates_parent_dirs(tmp_path):
    target = tmp_path / "nested" / "dir" / "secrets.txt"
    write_password_file(target, "ok")
    assert target.read_text() == "ok"


def test_write_password_file_windows_acl_happens_before_payload_write(tmp_path, monkeypatch):
    target = tmp_path / "secrets.txt"
    observed_contents: list[str] = []

    monkeypatch.setattr(secret_output, "_is_windows", lambda: True)

    def fake_harden_acl(path):
        observed_contents.append(path.read_text())

    monkeypatch.setattr(secret_output, "_harden_windows_secret_acl", fake_harden_acl)

    write_password_file(target, "root:supersecret\n")

    assert observed_contents == [""]
    assert target.read_text() == "root:supersecret\n"


def test_write_password_file_windows_acl_failure_leaves_secret_unwritten(tmp_path, monkeypatch):
    target = tmp_path / "secrets.txt"

    monkeypatch.setattr(secret_output, "_is_windows", lambda: True)

    def fail_harden_acl(path):
        raise SecretFilePermissionError("acl refused")

    monkeypatch.setattr(secret_output, "_harden_windows_secret_acl", fail_harden_acl)

    with pytest.raises(SecretFilePermissionError, match="acl refused"):
        write_password_file(target, "root:supersecret\n")

    assert target.read_text() == ""
