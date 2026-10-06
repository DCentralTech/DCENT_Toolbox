"""SEC-4 (2026-06-02) — `dcent audit self` shipping-safety posture check.

A one-call local posture check (no miner contact). Verifies:
  1. release pubkey configured (env override OR baked-in pin),
  2. no dangerous lab/destructive DCENT_* env gates engaged,
  3. diag-bundle redaction on by default,
  4. dev no-auth posture gated behind the image posture — RELEASE is the
     DEFAULT since WS-A4 (2026-09-01); an explicit DCENT_DEV_IMAGE=1 /
     DCENT_RELEASE_IMAGE=0 opts out to DEV/LAB.
"""

from __future__ import annotations

import argparse
import csv
import io
import json

import pytest

from dcent_toolbox.cli.commands import audit
from dcent_toolbox.cli.commands.audit import (
    SELF_POSTURE_CLEAN,
    SELF_POSTURE_FINDINGS,
    _collect_self_findings,
    _self_verdict,
)


# A "clean ship" environment: a REAL (non-placeholder) release pubkey is
# configured via env override, no lab/destructive gates set, redaction on,
# release-image lockdown engaged. NOTE (SEC-PIN-1): the baked-in DEFAULT pin is
# the placeholder/dev key, which now deliberately FAILS SELF-001 (see
# test_placeholder_pin_alone_fails_self_001) — a genuine clean ship therefore
# requires a real key via env override (or a non-placeholder baked-in pin).
_REAL_RELEASE_PUBKEY_HEX = "11" * 32  # well-formed, non-placeholder
_PLACEHOLDER_RELEASE_PUBKEY_HEX = (
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
_CLEAN_ENV = {
    "DCENT_RELEASE_IMAGE": "1",
    "DCENT_RELEASE_PUBKEY_HEX": _REAL_RELEASE_PUBKEY_HEX,
    "DCENT_OTA_PUBLIC_KEY_HEX": _REAL_RELEASE_PUBKEY_HEX,
}


def _by_id(findings):
    return {f["check_id"]: f for f in findings}


# ---------------------------------------------------------------------------
# _collect_self_findings — pure function over env
# ---------------------------------------------------------------------------


def test_clean_env_all_checks_pass():
    findings = _collect_self_findings(env=dict(_CLEAN_ENV))
    by_id = _by_id(findings)
    assert by_id["SELF-001"]["ok"] is True  # real release key via env override
    assert by_id["SELF-002"]["ok"] is True  # no risky gates
    assert by_id["SELF-003"]["ok"] is True  # redaction on
    assert by_id["SELF-004"]["ok"] is True  # release image gate set
    assert by_id["SELF-005"]["ok"] is True  # ESP OTA release key configured
    state, worst = _self_verdict(findings)
    assert state == SELF_POSTURE_CLEAN
    assert worst == "INFO"


def test_baked_in_beta_pin_passes_self_001():
    findings = _collect_self_findings(env={"DCENT_RELEASE_IMAGE": "1"})
    by_id = _by_id(findings)
    assert by_id["SELF-001"]["ok"] is True
    assert "baked-in pin" in by_id["SELF-001"]["title"]


def test_placeholder_pin_alone_fails_self_001(monkeypatch):
    monkeypatch.setattr(
        audit,
        "get_pinned_release_pubkey_hex",
        lambda: _PLACEHOLDER_RELEASE_PUBKEY_HEX,
    )
    # SEC-PIN-1: with NO env override, SELF-001 falls back to the baked-in
    # DEFAULT pin, which is the shipped PLACEHOLDER/dev key. That must FAIL the
    # shipping-safety check (a package signed by its holder would clear the
    # NAND-flash gates) — it must NOT report a clean baked-in-pin PASS.
    findings = _collect_self_findings(env={"DCENT_RELEASE_IMAGE": "1"})
    by_id = _by_id(findings)
    assert by_id["SELF-001"]["ok"] is False
    assert by_id["SELF-001"]["severity"] == "HIGH"
    blob = (by_id["SELF-001"]["title"] + " " + by_id["SELF-001"]["detail"]).lower()
    assert "placeholder" in blob
    state, _ = _self_verdict(findings)
    assert state == SELF_POSTURE_FINDINGS


def test_release_image_default_posture_passes_self_004():
    # WS-A4 re-anchor (2026-09-01): an empty env used to mean the DEV posture
    # (SELF-004 MEDIUM). Since the RELEASE-default flip the same empty env
    # resolves to the RELEASE posture, so the lockdown check passes by
    # default — an additive strengthening; no assertion was deleted.
    findings = _collect_self_findings(env={})
    by_id = _by_id(findings)
    assert by_id["SELF-004"]["ok"] is True
    assert by_id["SELF-004"]["severity"] == "INFO"


def test_explicit_dev_opt_out_flags_self_004_medium():
    # WS-A4 re-anchor: the MEDIUM finding now fires only on an explicit
    # DEV/LAB opt-out (DCENT_DEV_IMAGE=1 / DCENT_RELEASE_IMAGE=0), preserving
    # the original test's intent (a dev host must be told the no-auth posture
    # is not shippable).
    findings = _collect_self_findings(env={"DCENT_DEV_IMAGE": "1"})
    by_id = _by_id(findings)
    assert by_id["SELF-004"]["ok"] is False
    assert by_id["SELF-004"]["severity"] == "MEDIUM"
    assert "DCENT_DEV_IMAGE" in by_id["SELF-004"]["detail"]


def test_release_pubkey_env_override_recognized():
    env = dict(_CLEAN_ENV)
    env["DCENT_RELEASE_PUBKEY_HEX"] = "ab" * 32
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-001"]["ok"] is True
    assert "env override" in by_id["SELF-001"]["title"]


def test_placeholder_env_override_fails_self_001():
    # H5: the env-override branch must run the SAME placeholder check as the
    # baked-in branch. Setting DCENT_RELEASE_PUBKEY_HEX to the placeholder/dev
    # key reintroduces the exact vuln the baked-in guard closes (a package
    # signed by the placeholder PRIVATE key would clear the NAND signature
    # gates) — it must FAIL HIGH, not report a clean env-override PASS.
    env = {
        "DCENT_RELEASE_PUBKEY_HEX": _PLACEHOLDER_RELEASE_PUBKEY_HEX,
        "DCENT_RELEASE_IMAGE": "1",
    }
    findings = _collect_self_findings(env=env)
    by_id = _by_id(findings)
    assert by_id["SELF-001"]["ok"] is False
    assert by_id["SELF-001"]["severity"] == "HIGH"
    blob = (by_id["SELF-001"]["title"] + " " + by_id["SELF-001"]["detail"]).lower()
    assert "placeholder" in blob
    state, _ = _self_verdict(findings)
    assert state == SELF_POSTURE_FINDINGS


def test_placeholder_env_file_override_fails_self_001(tmp_path):
    # H5: same placeholder guard must apply to the FILE override too.
    key_file = tmp_path / "release.pub"
    key_file.write_text(_PLACEHOLDER_RELEASE_PUBKEY_HEX, encoding="utf-8")
    env = {
        "DCENT_RELEASE_PUBKEY_FILE": str(key_file),
        "DCENT_RELEASE_IMAGE": "1",
    }
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-001"]["ok"] is False
    assert by_id["SELF-001"]["severity"] == "HIGH"
    assert "placeholder" in (
        by_id["SELF-001"]["title"] + " " + by_id["SELF-001"]["detail"]
    ).lower()


@pytest.mark.parametrize(
    "bad_hex",
    [
        "ab" * 31,           # 62 hex chars — too short (31 bytes)
        "ab" * 33,           # 66 hex chars — too long (33 bytes)
        "zz" * 32,           # right length but not valid hex
        "not-a-key",         # obviously malformed
    ],
)
def test_malformed_env_override_fails_self_001(bad_hex):
    # H5: a malformed env value is NOT a valid "configured" positive — a
    # typo'd / wrong-length key must fail closed, not silently pass.
    env = {
        "DCENT_RELEASE_PUBKEY_HEX": bad_hex,
        "DCENT_RELEASE_IMAGE": "1",
    }
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-001"]["ok"] is False
    assert by_id["SELF-001"]["severity"] == "HIGH"
    assert "malformed" in by_id["SELF-001"]["title"].lower()


def test_real_env_override_still_passes_self_001():
    # H5: a genuine, well-formed, non-placeholder key still reports ok=True.
    env = {
        "DCENT_RELEASE_PUBKEY_HEX": _REAL_RELEASE_PUBKEY_HEX,
        "DCENT_RELEASE_IMAGE": "1",
    }
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-001"]["ok"] is True
    assert "env override" in by_id["SELF-001"]["title"]


def test_missing_esp_ota_pubkey_fails_self_005():
    env = {
        "DCENT_RELEASE_IMAGE": "1",
        "DCENT_RELEASE_PUBKEY_HEX": _REAL_RELEASE_PUBKEY_HEX,
    }
    findings = _collect_self_findings(env=env)
    by_id = _by_id(findings)
    assert by_id["SELF-005"]["ok"] is False
    assert by_id["SELF-005"]["severity"] == "HIGH"
    assert "ESP OTA" in by_id["SELF-005"]["title"]
    state, _ = _self_verdict(findings)
    assert state == SELF_POSTURE_FINDINGS


@pytest.mark.parametrize(
    "bad_hex",
    [
        "ab" * 31,
        "ab" * 33,
        "zz" * 32,
        "not-a-key",
    ],
)
def test_malformed_esp_ota_pubkey_env_fails_self_005(bad_hex):
    env = dict(_CLEAN_ENV)
    env["DCENT_OTA_PUBLIC_KEY_HEX"] = bad_hex
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-005"]["ok"] is False
    assert by_id["SELF-005"]["severity"] == "HIGH"
    assert "malformed" in by_id["SELF-005"]["title"].lower()


def test_esp_ota_pubkey_file_override_passes_self_005(tmp_path):
    key_file = tmp_path / "esp-ota.pub"
    key_file.write_text(_REAL_RELEASE_PUBKEY_HEX, encoding="utf-8")
    env = dict(_CLEAN_ENV)
    env.pop("DCENT_OTA_PUBLIC_KEY_HEX")
    env["DCENT_OTA_PUBLIC_KEY_FILE"] = str(key_file)
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-005"]["ok"] is True
    assert "env override" in by_id["SELF-005"]["title"]


def test_destructive_gate_flags_self_002_critical():
    env = dict(_CLEAN_ENV)
    # DCENT_AM2_TRUST_DEGRADED_FW is classified `destructive` in the registry.
    env["DCENT_AM2_TRUST_DEGRADED_FW"] = "1"
    findings = _collect_self_findings(env=env)
    by_id = _by_id(findings)
    assert by_id["SELF-002"]["ok"] is False
    assert by_id["SELF-002"]["severity"] == "CRITICAL"
    assert "DCENT_AM2_TRUST_DEGRADED_FW" in by_id["SELF-002"]["detail"]
    state, worst = _self_verdict(findings)
    assert state == SELF_POSTURE_FINDINGS
    assert worst == "CRITICAL"


def test_lab_gate_flags_self_002_high_not_critical():
    env = dict(_CLEAN_ENV)
    # DCENT_ALLOW_UNSIGNED_INSTALL is classified `lab`.
    env["DCENT_ALLOW_UNSIGNED_INSTALL"] = "1"
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-002"]["ok"] is False
    assert by_id["SELF-002"]["severity"] == "HIGH"


def test_gate_set_to_zero_is_not_engaged():
    env = dict(_CLEAN_ENV)
    env["DCENT_AM2_TRUST_DEGRADED_FW"] = "0"  # explicitly off
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-002"]["ok"] is True


def test_diag_no_redact_env_flags_self_003():
    env = dict(_CLEAN_ENV)
    env["DCENT_DIAG_NO_REDACT"] = "1"
    by_id = _by_id(_collect_self_findings(env=env))
    assert by_id["SELF-003"]["ok"] is False
    assert by_id["SELF-003"]["severity"] == "HIGH"


# ---------------------------------------------------------------------------
# run_self — output formats + dispatcher
# ---------------------------------------------------------------------------


def _self_args(fmt="json"):
    return argparse.Namespace(output_format=fmt, verbose=False, quiet=False)


def test_run_self_json_envelope_shape(capsys, monkeypatch):
    monkeypatch.setattr(audit, "_collect_self_findings", lambda env=None: [
        {"check_id": "SELF-001", "severity": "INFO", "title": "ok", "ok": True,
         "detail": "", "remediation": ""},
    ])
    audit.run_self(_self_args("json"))
    payload = json.loads(capsys.readouterr().out)
    block = payload["audit_self"]
    assert block["proof_ladder_state"] == SELF_POSTURE_CLEAN
    assert block["proof_scope"] == "local_posture_only"
    assert block["device_contact"] == "none"
    assert block["worst_severity"] == "INFO"
    assert len(block["findings"]) == 1


def test_run_self_json_reports_findings_state(capsys, monkeypatch):
    monkeypatch.setattr(audit, "_collect_self_findings", lambda env=None: [
        {"check_id": "SELF-002", "severity": "CRITICAL", "title": "bad", "ok": False,
         "detail": "boom", "remediation": "unset it"},
    ])
    audit.run_self(_self_args("json"))
    block = json.loads(capsys.readouterr().out)["audit_self"]
    assert block["proof_ladder_state"] == SELF_POSTURE_FINDINGS
    assert block["worst_severity"] == "CRITICAL"


def test_run_self_csv_has_check_columns(capsys, monkeypatch):
    monkeypatch.setattr(audit, "_collect_self_findings", lambda env=None: [
        {"check_id": "SELF-001", "severity": "INFO", "title": "ok", "ok": True,
         "detail": "d", "remediation": ""},
    ])
    audit.run_self(_self_args("csv"))
    rows = list(csv.DictReader(io.StringIO(capsys.readouterr().out)))
    assert rows[0]["check_id"] == "SELF-001"
    assert rows[0]["severity"] == "INFO"
    assert rows[0]["ok"] == "True"


def test_run_self_table_human_output(capsys, monkeypatch):
    monkeypatch.setattr(audit, "_collect_self_findings", lambda env=None: [
        {"check_id": "SELF-004", "severity": "MEDIUM", "title": "lockdown off",
         "ok": False, "detail": "set DCENT_RELEASE_IMAGE", "remediation": "do it"},
    ])
    audit.run_self(_self_args("table"))
    out = capsys.readouterr().out
    assert "dcent audit self" in out
    assert "SELF-004" in out
    assert SELF_POSTURE_FINDINGS in out


def test_audit_dispatcher_routes_self(capsys, monkeypatch):
    """`dcent audit self` → run_self, NEVER contacts a miner."""
    monkeypatch.setattr(audit, "get_targets", lambda args: (_ for _ in ()).throw(
        AssertionError("get_targets must not run for `audit self`")
    ))
    args = argparse.Namespace(
        targets=["self"], dry_run=False, output_format="json",
        verbose=False, quiet=False,
    )
    audit.run(args)
    payload = json.loads(capsys.readouterr().out)
    assert "audit_self" in payload
    assert payload["audit_self"]["device_contact"] == "none"
