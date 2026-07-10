"""Tests for `dcent password` CLI structured output and proof scope.

Read-only credential probe. Honest distinctions:
- target_observed_credentials_recovered — at least one default credential
  matched.
- target_observed_no_credentials — every tested credential rejected; the
  default list is exhausted, but a real custom password is still possible.
- target_unreachable — exception during op (no longer silently dropped
  via the old `for r in results if r.data` filter).
- not_target_contacted — `--dry-run`.

Recovered credentials are first-class row fields (`first_ssh`,
`first_http_basic`, `first_http_digest`, plus per-transport counts) so
fleet rotation pipelines can capture them — the same automation contract
as harden's `new_password` field.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import password
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


class _FakeCredentialResult:
    """Mirrors CredentialResult's public interface."""

    def __init__(
        self,
        ip: str,
        ssh_creds: list[tuple[str, str]] | None = None,
        http_creds: list[tuple[str, str]] | None = None,
        http_digest_creds: list[tuple[str, str]] | None = None,
    ):
        self.ip = ip
        self.ssh_creds = ssh_creds or []
        self.http_creds = http_creds or []
        self.http_digest_creds = http_digest_creds or []

    @property
    def has_any(self) -> bool:
        return bool(self.ssh_creds or self.http_creds or self.http_digest_creds)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "ssh": [{"user": u, "pass": p} for u, p in self.ssh_creds],
            "http_basic": [{"user": u, "pass": p} for u, p in self.http_creds],
            "http_digest": [{"user": u, "pass": p} for u, p in self.http_digest_creds],
        }


def _password_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        extra=[],
        ssh_only=False,
        http_only=False,
        dry_run=False,
        output_format="json",
        # SEC-1 (2026-06-02): recovered passwords are redacted by default;
        # legacy assertions opt back in with show_secrets=True.
        show_secrets=False,
        password_out=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_password_row_recovered_uses_credentials_recovered_proof_scope():
    row = password._password_row(
        ip="192.168.1.10",
        success=True,
        password_state=password.PASSWORD_STATE_RECOVERED,
        proof_scope=password.PASSWORD_PROOF_TARGET_OBSERVED_CREDENTIALS_RECOVERED,
        ssh_count=2,
        http_basic_count=1,
        http_digest_count=0,
        first_ssh="root:root",
        first_http_basic="root:admin",
        first_http_digest="",
        detail="Recovered 2 SSH + 1 HTTP-Basic + 0 HTTP-Digest credential(s).",
    )
    assert row["password_state"] == "credentials_recovered"
    assert row["proof_scope"] == "target_observed_credentials_recovered"
    assert row["ssh_count"] == 2
    assert row["http_basic_count"] == 1
    assert row["first_ssh"] == "root:root"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(password, "get_targets", lambda args: [])

    password.run(_password_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(password, "get_targets", lambda args: miners)

    async def fail_test(*args, **kwargs):
        raise AssertionError("test_credentials must not run during --dry-run")

    monkeypatch.setattr(password, "test_credentials", fail_test)

    password.run(_password_args(dry_run=True, extra=["pw1", "pw2"]))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["password_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["success"] is True
    assert row["ssh_count"] == 0
    assert row["first_ssh"] == ""
    assert "SSH and HTTP-Basic + HTTP-Digest" in row["detail"]
    assert "2 --extra entries" in row["detail"]
    # Caveat must explain that no_credentials is not absence of credentials.
    assert "does not prove the miner has no credentials" in row["detail"]


def test_run_dry_run_with_ssh_only_lists_only_ssh(capsys, monkeypatch):
    monkeypatch.setattr(password, "get_targets", lambda args: [Miner(ip="192.168.1.10")])

    password.run(_password_args(dry_run=True, ssh_only=True))

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert "SSH" in row["detail"]
    assert "HTTP-Basic" not in row["detail"]


def test_run_credentials_recovered_emits_recovered_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(
            miner.ip,
            ssh_creds=[("root", "root"), ("admin", "admin")],
            http_creds=[("root", "root")],
            http_digest_creds=[("root", "admin")],
        )

    monkeypatch.setattr(password, "test_credentials", fake_test)

    # --show-secrets opts into the cleartext credential strings.
    password.run(_password_args(show_secrets=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["password_state"] == "credentials_recovered"
    assert row["proof_scope"] == "target_observed_credentials_recovered"
    assert row["ssh_count"] == 2
    assert row["http_basic_count"] == 1
    assert row["http_digest_count"] == 1
    assert row["first_ssh"] == "root:root"
    assert row["first_http_basic"] == "root:root"
    assert row["first_http_digest"] == "root:admin"
    # Full report still in envelope for automation that wants every cred.
    assert "report" in row
    assert len(row["report"]["ssh"]) == 2


def test_run_credentials_redacted_by_default(capsys, monkeypatch):
    """SEC-1: recovered passwords are redacted by default (usernames kept)."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(
            miner.ip,
            ssh_creds=[("root", "supersecret")],
            http_digest_creds=[("admin", "hunter2")],
        )

    monkeypatch.setattr(password, "test_credentials", fake_test)

    password.run(_password_args())  # show_secrets=False by default

    out = capsys.readouterr().out
    assert "supersecret" not in out
    assert "hunter2" not in out
    row = json.loads(out)["results"][0]
    # Username preserved, password redacted.
    assert row["first_ssh"] == "root:<redacted>"
    assert row["first_http_digest"] == "admin:<redacted>"
    # The embedded report's `pass` fields are redacted too.
    assert row["report"]["ssh"][0]["user"] == "root"
    assert row["report"]["ssh"][0]["pass"] == "<redacted>"


def test_run_password_out_writes_credentials_file_and_redacts_stdout(
    capsys, monkeypatch, tmp_path
):
    """SEC-1: --password-out captures cleartext creds to a 0600 file."""
    import os
    import stat

    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(
            miner.ip,
            ssh_creds=[("root", "supersecret")],
        )

    monkeypatch.setattr(password, "test_credentials", fake_test)

    out_file = tmp_path / "creds.txt"
    password.run(_password_args(password_out=str(out_file)))

    out = capsys.readouterr().out
    assert "supersecret" not in out  # redacted from stdout
    contents = out_file.read_text()
    assert "root:supersecret" in contents
    assert "192.168.1.10" in contents
    mode = stat.S_IMODE(os.stat(out_file).st_mode)
    if os.name == "posix":
        assert mode == 0o600, oct(mode)


def test_run_no_credentials_emits_target_observed_no_credentials_proof_scope(capsys, monkeypatch):
    """A no-match result is NOT the same as 'miner has no password' — the
    detail string must call this out explicitly so automation cannot
    promote `target_observed_no_credentials` to 'this miner is open'.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(miner.ip)

    monkeypatch.setattr(password, "test_credentials", fake_test)

    password.run(_password_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["password_state"] == "no_credentials_found"
    assert row["proof_scope"] == "target_observed_no_credentials"
    assert row["ssh_count"] == 0
    assert row["first_ssh"] == ""
    # Caveat carries through to the detail.
    assert "does not prove the miner has no credentials" in row["detail"]


def test_run_target_unreachable_emits_failure_row(capsys, monkeypatch):
    """SSH/HTTP exception during password test must NOT silently drop the
    target — same regression class as the audit / clean / harden /
    fingerprint / eeprom fixes from previous waves.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        raise RuntimeError("network teardown")

    monkeypatch.setattr(password, "test_credentials", fake_test)

    password.run(_password_args())

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["password_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "network teardown" in row["detail"]
    assert row["first_ssh"] == ""
    assert "report" not in row


def test_run_csv_mode_emits_csv_with_first_class_credential_columns(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(
            miner.ip,
            ssh_creds=[("root", "root")],
            http_digest_creds=[("root", "admin")],
        )

    monkeypatch.setattr(password, "test_credentials", fake_test)

    password.run(_password_args(output_format="csv", show_secrets=True))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["password_state"] == "credentials_recovered"
    assert row["proof_scope"] == "target_observed_credentials_recovered"
    assert row["ssh_count"] == "1"
    assert row["http_digest_count"] == "1"
    assert row["http_basic_count"] == "0"
    assert row["first_ssh"] == "root:root"
    assert row["first_http_digest"] == "root:admin"


def test_run_table_mode_keeps_legacy_table_with_proof_scope_column(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(miner.ip, ssh_creds=[("root", "root")])

    monkeypatch.setattr(password, "test_credentials", fake_test)

    password.run(_password_args(output_format="table", show_secrets=True))

    out = capsys.readouterr().out
    assert "Credential Recovery Results" in out
    assert "192.168.1.10" in out
    assert "root:root" in out
    # Table output now includes a proof scope column. Rich may elide the
    # long state name with `...` in narrow terminals — a "target_" prefix
    # match is enough to verify the column was emitted.
    assert "target_" in out


def test_run_json_mode_does_not_leak_human_readable_count_line(capsys, monkeypatch):
    """The previous code printed the 'X/Y miners with recovered credentials'
    summary to console UNCONDITIONALLY — even in JSON mode, where it
    would corrupt the JSON output. The fix moves that line into the
    table-only branch.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(password, "get_targets", lambda args: [miner])

    async def fake_test(miner, extra_passwords=None, test_ssh=True, test_http=True):
        return _FakeCredentialResult(miner.ip, ssh_creds=[("root", "root")])

    monkeypatch.setattr(password, "test_credentials", fake_test)

    password.run(_password_args(output_format="json"))

    out = capsys.readouterr().out
    # Output must be a single valid JSON document — no trailing summary line.
    payload = json.loads(out)
    assert "results" in payload
    assert "miners with recovered credentials" not in out
