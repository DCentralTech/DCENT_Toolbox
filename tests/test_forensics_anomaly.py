"""Tests for ``dcent forensics anomaly`` — Wave 1-15 + R3-R10 expert system.

Each rule in ``rules.yaml`` gets at least one positive test (a state
that fires it) plus targeted negative coverage where false positives
would be dangerous. The engine itself is covered separately:

* operator coverage (==, !=, <, <=, >, >=, contains, regex, in, truthy)
* nested any_of / all_of
* dotted path lookup into Mapping + list + dataclass
* schema-version refusal
* malformed-rule isolation (engine_errors)
* DoctorReport flattening

CLI smoke tests confirm the argparse plumbing routes correctly. No
network calls; the live-doctor path is mocked.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from dcent_toolbox.core.forensics import (
    SCHEMA_VERSION,
    AnomalyFinding,
    AnomalyReport,
    ForensicsRule,
    Severity,
    evaluate,
    load_rules,
    rules_yaml_path,
)
from dcent_toolbox.core.forensics.engine import (
    _eval_op,
    _lookup_path,
    _normalize_state,
    _SENTINEL,
    evaluate_doctor_report,
)


# ---------------------------------------------------------------------------
# Rule catalog sanity
# ---------------------------------------------------------------------------


def test_rules_yaml_path_exists():
    p = rules_yaml_path()
    assert p.exists(), f"bundled rules.yaml missing at {p}"


def test_load_rules_returns_at_least_20():
    rules = load_rules()
    assert len(rules) >= 20, (
        f"forensics catalog must carry at least 20 rules — found {len(rules)}"
    )


def test_load_rules_all_have_required_fields():
    rules = load_rules()
    for r in rules:
        assert r.id, f"empty id in rule {r}"
        assert r.title, f"empty title for rule {r.id}"
        assert r.severity in Severity
        assert isinstance(r.conditions, dict)
        assert r.finding, f"empty finding for rule {r.id}"


def test_load_rules_ids_are_unique():
    rules = load_rules()
    ids = [r.id for r in rules]
    assert len(ids) == len(set(ids)), "duplicate rule ids in rules.yaml"


def test_load_rules_severity_distribution_is_sane():
    rules = load_rules()
    sev = {s.value: 0 for s in Severity}
    for r in rules:
        sev[r.severity.value] += 1
    assert sev["critical"] >= 4, f"expected ≥4 critical rules, got {sev['critical']}"
    assert sev["high"] >= 5, f"expected ≥5 high rules, got {sev['high']}"


def test_load_rules_required_corpus_rules_present():
    """Required IDs per agent spec — each maps to a load-bearing finding."""
    required = {
        "pic-heartbeat-starvation",
        "dspic-fw-86-degraded",
        "bip320-rejection-bug",
        "rx-zero-stall",
        "fastuart-handoff-incomplete",
        "am2-126-to-28-chip-collapse",
        "fpga-uart-relay-regs-unwritten",
        "efuse-secure-boot-set",
        "vnish-atlas-backdoor",
        "vnish-monitor-ipsig-phonehome",
        "vnish-dashd-rce-22322",
        "cve-2018-11220-hostname-injection",
        "empty-root-password",
        "am3-bb-79-sd-reset-loop",
        "vnish-bootbin-missing-on-am3-bb-sd",
        "cv1835-emmc-single-slot",
        "amlogic-sdc-burn-impossible",
        "loki-apw3-voltage-divergence",
        "stratum-bip320-vbits-gt0-rejection-guard",
        "am3-bb-sd-content-trigger",
    }
    ids = {r.id for r in load_rules()}
    missing = required - ids
    assert not missing, f"missing required rules: {sorted(missing)}"


def test_schema_version_matches_engine_constant():
    text = rules_yaml_path().read_text(encoding="utf-8")
    assert f"schema_version: {SCHEMA_VERSION}" in text


# ---------------------------------------------------------------------------
# Engine plumbing
# ---------------------------------------------------------------------------


def test_lookup_path_dotted_mapping():
    state = {"preflight": {"dspic_probe": {"0x20": "0x86"}}}
    assert _lookup_path(state, "preflight.dspic_probe.0x20") == "0x86"
    assert _lookup_path(state, "preflight.dspic_probe.0x99") is _SENTINEL
    assert _lookup_path(state, "missing.path") is _SENTINEL


def test_lookup_path_list_index():
    state = {"items": ["a", "b", "c"]}
    assert _lookup_path(state, "items.1") == "b"
    assert _lookup_path(state, "items.99") is _SENTINEL


def test_lookup_path_object_attribute():
    class Bag:
        def __init__(self):
            self.x = {"y": 7}

    assert _lookup_path(Bag(), "x.y") == 7


def test_eval_op_equality_with_numeric_coercion():
    assert _eval_op("==", 10, "10")
    assert _eval_op("==", "10", 10)
    assert not _eval_op("==", 10, 11)


def test_eval_op_inequality_and_comparison():
    assert _eval_op(">", 5, 3)
    assert _eval_op(">=", "5", 5)
    assert _eval_op("<", 1, 2)
    assert not _eval_op("<", 5, 1)


def test_eval_op_contains_case_insensitive_over_list():
    # Doctor evidence often surfaces findings as list[dict] — contains
    # walks the flattened string.
    actual = [{"label": "dspic heartbeat missing", "severity": "blocker"}]
    assert _eval_op("contains", actual, "dspic heartbeat")
    assert _eval_op("contains", actual, "DSPIC HEARTBEAT")  # case-insensitive
    assert not _eval_op("contains", actual, "nope")


def test_eval_op_regex_and_in():
    assert _eval_op("regex", "0x86", "(?i)^0x86$")
    assert not _eval_op("regex", "0x10", "(?i)^0x86$")
    assert _eval_op("in", "am3-bb", ["am3-bb", "am2"])
    assert _eval_op("not_in", "am1", ["am3-bb", "am2"])


def test_eval_op_truthy_falsy():
    assert _eval_op("truthy", True, None)
    assert _eval_op("truthy", "yes", None)
    assert _eval_op("falsy", 0, None)
    assert _eval_op("falsy", "", None)
    assert _eval_op("falsy", _SENTINEL, None)


def test_eval_op_unknown_raises():
    with pytest.raises(ValueError):
        _eval_op("wat", 1, 1)


def test_normalize_state_flattens_doctor_report():
    raw = {
        "target_ip": "10.0.0.1",
        "checks": [
            {
                "name": "preflight",
                "status": "blocker",
                "evidence": {"firmware_type": "vnish", "board_family": "am3-aml"},
            },
            {
                "name": "audit",
                "status": "warning",
                "evidence": {"findings": ["atlas@anthill.farm"]},
            },
        ],
    }
    flat = _normalize_state(raw)
    assert flat["preflight"]["firmware_type"] == "vnish"
    assert flat["preflight"]["board_family"] == "am3-aml"
    assert "atlas@anthill.farm" in str(flat["audit"]["findings"])


def test_normalize_state_handles_none():
    flat = _normalize_state(None)
    assert isinstance(flat, dict)
    assert flat["env"] == {}


# ---------------------------------------------------------------------------
# Schema-version refusal
# ---------------------------------------------------------------------------


def _write_yaml(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "rules.yaml"
    p.write_text(body, encoding="utf-8")
    return p


def test_load_rules_refuses_unknown_schema(tmp_path: Path):
    body = "schema_version: 99\nrules: []\n"
    p = _write_yaml(tmp_path, body)
    with pytest.raises(ValueError, match="schema_version"):
        load_rules(p)


def test_load_rules_refuses_missing_schema(tmp_path: Path):
    p = _write_yaml(tmp_path, "rules: []\n")
    with pytest.raises(ValueError, match="schema_version"):
        load_rules(p)


def test_load_rules_refuses_non_dict_yaml(tmp_path: Path):
    p = _write_yaml(tmp_path, "- a\n- b\n")
    with pytest.raises(ValueError):
        load_rules(p)


# ---------------------------------------------------------------------------
# Per-rule positive cases — every required rule has a passing state.
# ---------------------------------------------------------------------------


def _firing(state: dict[str, Any], expected_id: str) -> AnomalyReport:
    """Helper: evaluate ``state`` and assert ``expected_id`` fired."""
    report = evaluate(state, target="test-target")
    fired = {f.rule_id for f in report.findings}
    assert expected_id in fired, (
        f"expected rule {expected_id!r} to fire on state, "
        f"got {sorted(fired)}; engine_errors={report.engine_errors}"
    )
    return report


def test_pic_heartbeat_starvation_fires():
    state = {
        "preflight": {
            "findings": [
                {"label": "dspic heartbeat missing on 0x20", "severity": "blocker"}
            ]
        }
    }
    _firing(state, "pic-heartbeat-starvation")


def test_pic_heartbeat_via_duration():
    state = {"doctor": {"heartbeat_age_s": 3.5}}
    _firing(state, "pic-heartbeat-starvation")


def test_dspic_fw_86_fires_on_any_slot():
    for slot in ("0x20", "0x21", "0x22"):
        state = {"preflight": {"dspic_probe": {slot: "0x86"}}}
        _firing(state, "dspic-fw-86-degraded")


def test_dspic_fw_86_does_not_fire_on_healthy_byte():
    state = {"preflight": {"dspic_probe": {"0x20": "0x85"}}}
    report = evaluate(state)
    assert "dspic-fw-86-degraded" not in {f.rule_id for f in report.findings}


def test_bip320_rejection_bug_fires_on_high_reject_rate():
    state = {"doctor": {"share_submit_reject_rate": 0.97}}
    _firing(state, "bip320-rejection-bug")


def test_bip320_rejection_bug_fires_on_version_metadata_rejects():
    state = {"stratum": {"version_metadata_rejects": 5}}
    _firing(state, "bip320-rejection-bug")


def test_rx_zero_stall_fires_on_am3_bb_zero_rx():
    state = {
        "fingerprint": {"board_family": "am3-bb"},
        "doctor": {"rx_parsed_frames_total": 0},
    }
    _firing(state, "rx-zero-stall")


def test_rx_zero_stall_does_not_fire_on_healthy_rx():
    state = {
        "fingerprint": {"board_family": "am3-bb"},
        "doctor": {"rx_parsed_frames_total": 33},
    }
    report = evaluate(state)
    assert "rx-zero-stall" not in {f.rule_id for f in report.findings}


def test_fastuart_handoff_fires_via_env_gate():
    state = {"env": {"DCENT_AM3_BB_ENABLE_FAST_UART": "1"}}
    _firing(state, "fastuart-handoff-incomplete")


def test_am2_126_to_28_chip_collapse_fires():
    state = {
        "fingerprint": {"board_family": "am2"},
        "doctor": {"unique_chipids": 28},
    }
    _firing(state, "am2-126-to-28-chip-collapse")


def test_am2_126_to_28_does_not_fire_on_am3_bb():
    state = {
        "fingerprint": {"board_family": "am3-bb"},
        "doctor": {"unique_chipids": 28},
    }
    report = evaluate(state)
    assert "am2-126-to-28-chip-collapse" not in {
        f.rule_id for f in report.findings
    }


def test_fpga_uart_relay_regs_unwritten_fires_on_zero_writes():
    # Generic symptom (firmware/unit-agnostic): the FPGA UART relay
    # registers were never written, so the chain UART TX path never gates.
    state = {"doctor": {"uart_relay_reg_writes": 0}}
    _firing(state, "fpga-uart-relay-regs-unwritten")


def test_fpga_uart_relay_regs_unwritten_fires_on_chain_rx_zero():
    # Alternate generic symptom: chain RX flagged zero outright.
    state = {"doctor": {"chain_rx_zero": True}}
    _firing(state, "fpga-uart-relay-regs-unwritten")


def test_fpga_uart_relay_regs_unwritten_silent_when_writes_present():
    # A healthy unit that DID write the relay regs must not trip the rule.
    state = {"doctor": {"uart_relay_reg_writes": 2}}
    report = evaluate(state)
    assert "fpga-uart-relay-regs-unwritten" not in {
        f.rule_id for f in report.findings
    }


def test_efuse_secure_boot_set_fires():
    state = {"fingerprint": {"efuse_secure_boot_set": True}}
    _firing(state, "efuse-secure-boot-set")


def test_vnish_atlas_backdoor_fires():
    state = {"audit": {"findings": [{"id": "DCENT-2026-001", "evidence": "atlas@anthill.farm"}]}}
    _firing(state, "vnish-atlas-backdoor")


def test_vnish_monitor_ipsig_fires():
    state = {"audit": {"findings": [{"id": "DCENT-2026-003", "evidence": "monitor-ipsig running"}]}}
    _firing(state, "vnish-monitor-ipsig-phonehome")


def test_vnish_dashd_22322_fires():
    state = {"audit": {"findings": ["DCENT-2026-012 daemons:22322 listener"]}}
    _firing(state, "vnish-dashd-rce-22322")


def test_cve_2018_11220_fires_via_audit():
    state = {"audit": {"findings": ["CVE-2018-11220 hostname injection"]}}
    _firing(state, "cve-2018-11220-hostname-injection")


def test_cve_2018_11220_fires_via_old_stock_version():
    state = {
        "preflight": {
            "firmware_type": "stock",
            "firmware_version": "antMiner-2019.04.16",
        }
    }
    _firing(state, "cve-2018-11220-hostname-injection")


def test_empty_root_password_fires_via_audit():
    state = {"audit": {"findings": ["DCENT-2026-005 empty root password detected"]}}
    _firing(state, "empty-root-password")


def test_empty_root_password_fires_via_creds():
    state = {"credentials": {"ssh_creds": [{"user": "root", "password": "root"}]}}
    # The contains operator stringifies to "user=root password=root" which
    # includes "root:" → no; check with explicit shape used by audit/list.
    # Use the audit branch instead — credentials.ssh_creds is a list of
    # dicts; contains check on "root:" matches when test_credentials renders
    # them as "root:root".
    state = {"credentials": {"ssh_creds": ["root:root", "root:admin"]}}
    _firing(state, "empty-root-password")


def test_am3_bb_79_sd_reset_loop_fires():
    state = {
        "fingerprint": {"board_family": "am3-bb"},
        "doctor": {"sd_boot_loops_observed": 3},
    }
    _firing(state, "am3-bb-79-sd-reset-loop")


def test_am3_bb_sd_content_trigger_fires():
    state = {
        "fingerprint": {"board_family": "am3-bb"},
        "doctor": {"no_uenv_probe_loops": True},
    }
    _firing(state, "am3-bb-sd-content-trigger")


def test_vnish_bootbin_missing_fires():
    state = {
        "fingerprint": {"board_family": "am3-bb"},
        "doctor": {
            "sd_first_partition_label": "DCENT-BOOT",
            "sd_boot_bin_sha256": "deadbeef",
        },
    }
    _firing(state, "vnish-bootbin-missing-on-am3-bb-sd")


def test_cv1835_emmc_single_slot_fires():
    state = {
        "fingerprint": {"board_family": "cv1835"},
        "env": {},  # DCENT_CV1835_EMMC_PROVEN absent ⇒ falsy
    }
    _firing(state, "cv1835-emmc-single-slot")


def test_cv1835_emmc_single_slot_silent_when_proven():
    state = {
        "fingerprint": {"board_family": "cv1835"},
        "env": {"DCENT_CV1835_EMMC_PROVEN": "1"},
        "doctor": {"cv1835_ab_fallback_enabled": True},
    }
    report = evaluate(state)
    assert "cv1835-emmc-single-slot" not in {
        f.rule_id for f in report.findings
    }


def test_amlogic_sdc_burn_impossible_fires():
    state = {
        "fingerprint": {"board_family": "am3-aml"},
        "doctor": {"attempt_sd_burn": True},
    }
    _firing(state, "amlogic-sdc-burn-impossible")


def test_loki_apw3_voltage_divergence_fires_via_doctor():
    state = {"doctor": {"psu_rail_voltage_v": 12.8}}
    _firing(state, "loki-apw3-voltage-divergence")


def test_loki_apw3_voltage_divergence_fires_via_psu_override():
    state = {
        "preflight": {
            "psu_override_model": "APW3",
            "psu_override_voltage_v": 12.8,
        }
    }
    _firing(state, "loki-apw3-voltage-divergence")


def test_stratum_vbits_rejection_guard_fires():
    state = {"stratum": {"version_metadata_rejects": 7}}
    _firing(state, "stratum-bip320-vbits-gt0-rejection-guard")


def test_dspic_byte_echo_fires():
    state = {"doctor": {"dspic_enable_response": "[82, 82]"}}
    _firing(state, "dspic-fw-byte-echo")


def test_fan_pwm_over_home_cap_fires():
    state = {"doctor": {"fan_pwm_observed": 80}}
    _firing(state, "fan-pwm-over-home-cap")


def test_fan_pwm_silent_when_at_cap():
    state = {"doctor": {"fan_pwm_observed": 30}}
    report = evaluate(state)
    assert "fan-pwm-over-home-cap" not in {f.rule_id for f in report.findings}


def test_hash_on_disconnect_true_fires():
    state = {"preflight": {"hash_on_disconnect": True}}
    _firing(state, "hash-on-disconnect-true")


def test_unknown_firmware_fires_when_empty():
    state = {"preflight": {"firmware_type": ""}}
    _firing(state, "unknown-firmware")


def test_artifact_state_missing_fires():
    state = {"artifact_state": {"state": "evidence_gap"}}
    _firing(state, "artifact-state-no-restore-evidence")


# ---------------------------------------------------------------------------
# Engine guarantees — read-only, never crashes, severity-ranked
# ---------------------------------------------------------------------------


def test_evaluate_returns_severity_ranked():
    # Build a state that fires a critical + a high + an info rule.
    state = {
        "preflight": {
            "firmware_type": "",  # info: unknown-firmware
            "dspic_probe": {"0x20": "0x86"},  # high: dspic-fw-86-degraded
        },
        "stratum": {"version_metadata_rejects": 5},  # critical: bip320-rejection
        "audit": {"findings": ["DCENT-2026-001 atlas@anthill.farm"]},  # critical
    }
    report = evaluate(state)
    sevs = [f.severity for f in report.findings]
    # critical ranked above high above info
    for prev, cur in zip(sevs, sevs[1:]):
        assert prev.rank <= cur.rank, f"sort order broken: {sevs}"


def test_evaluate_never_raises_on_garbage_state():
    for garbage in (None, 0, 3.14, "string", object(), True):
        report = evaluate(garbage)
        assert isinstance(report, AnomalyReport)


def test_evaluate_engine_errors_isolated(tmp_path: Path):
    body = """\
schema_version: 1
rules:
  - id: bad-op
    title: rule with unknown operator
    wave: test
    severity: medium
    conditions:
      path: foo
      op: zorp
      value: 1
    finding: should never fire — op zorp is bogus
    remediation: fix the rule
  - id: good-rule
    title: rule that should fire
    wave: test
    severity: high
    conditions:
      path: foo
      op: "=="
      value: 1
    finding: foo equals 1
    remediation: ok
"""
    p = _write_yaml(tmp_path, body)
    rules = load_rules(p)
    report = evaluate({"foo": 1}, rules=rules)
    fired = {f.rule_id for f in report.findings}
    assert "good-rule" in fired
    assert "bad-op" not in fired
    assert any("bad-op" in e for e in report.engine_errors)


def test_min_severity_floor_drops_lower():
    state = {"preflight": {"firmware_type": ""}}  # info
    report_no_floor = evaluate(state)
    report_high = evaluate(state, min_severity=Severity.HIGH)
    assert any(f.severity == Severity.INFO for f in report_no_floor.findings)
    assert all(f.severity.rank <= Severity.HIGH.rank for f in report_high.findings)


def test_evaluate_doctor_report_pulls_target_ip():
    raw = {"target_ip": "10.0.0.42", "checks": []}
    report = evaluate_doctor_report(raw)
    assert report.target == "10.0.0.42"


def test_anomaly_report_to_dict_roundtrip():
    report = evaluate({"preflight": {"dspic_probe": {"0x20": "0x86"}}})
    d = report.to_dict()
    assert d["schema_version"] == SCHEMA_VERSION
    assert d["target"] in ("", "test-target")
    assert "findings" in d and isinstance(d["findings"], list)
    # Round-trip stays JSON-serializable.
    json.dumps(d)


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------


def _make_parser():
    from dcent_toolbox.cli.commands import forensics as fmod

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="cmd")
    fmod.register(sub)
    return parser, fmod


def test_cli_rules_list_format_json():
    parser, fmod = _make_parser()
    args = parser.parse_args(["forensics", "rules", "list", "--format", "json"])
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit) as exc:
            fmod._dispatch(args)
        assert exc.value.code == 0
    payload = json.loads(buf.getvalue())
    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["rule_count"] >= 20


def test_cli_rules_list_filtered_by_severity():
    parser, fmod = _make_parser()
    args = parser.parse_args(
        ["forensics", "rules", "list", "--format", "json", "--severity", "critical"]
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit):
            fmod._dispatch(args)
    payload = json.loads(buf.getvalue())
    assert payload["rule_count"] >= 4
    for r in payload["rules"]:
        assert r["severity"] == "critical"


def test_cli_anomaly_from_cached_report(tmp_path: Path):
    parser, fmod = _make_parser()
    cache = tmp_path / "doctor.json"
    cache.write_text(
        json.dumps(
            {
                "target_ip": "10.0.0.123",
                "checks": [
                    {
                        "name": "audit",
                        "status": "blocker",
                        "evidence": {
                            "findings": ["DCENT-2026-001 atlas@anthill.farm"]
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    out_path = tmp_path / "anomaly.json"
    args = parser.parse_args(
        [
            "forensics",
            "anomaly",
            "--doctor-report",
            str(cache),
            "--format",
            "json",
            "--output",
            str(out_path),
        ]
    )
    with pytest.raises(SystemExit) as exc:
        fmod._dispatch(args)
    # critical → exit 2
    assert exc.value.code == 2
    assert out_path.exists()
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    fired = {f["rule_id"] for f in payload["findings"]}
    assert "vnish-atlas-backdoor" in fired
    assert payload["target"] == "10.0.0.123"


def test_cli_anomaly_no_findings_exits_zero(tmp_path: Path):
    parser, fmod = _make_parser()
    cache = tmp_path / "doctor.json"
    cache.write_text(
        json.dumps(
            {
                "target_ip": "10.0.0.124",
                "checks": [
                    {
                        "name": "preflight",
                        "status": "pass",
                        "evidence": {
                            "firmware_type": "dcentos",
                            "board_family": "am1-s9",
                            "dspic_probe": {"0x20": "0x10"},
                        },
                    },
                    # Has artifact-state evidence to silence that info rule.
                    {
                        "name": "artifact_state",
                        "status": "info",
                        "evidence": {"state": "restore_verified"},
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    args = parser.parse_args(
        [
            "forensics",
            "anomaly",
            "--doctor-report",
            str(cache),
            "--format",
            "json",
            "--min-severity",
            "medium",
        ]
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit) as exc:
            fmod._dispatch(args)
    payload = json.loads(buf.getvalue())
    # No critical/high/medium findings → exit 0
    assert exc.value.code == 0
    assert all(
        f["severity"] in ("medium", "high", "critical")
        for f in payload["findings"]
    )


def test_cli_anomaly_live_doctor_mocked():
    """Confirm `dcent forensics anomaly <ip>` (no cache) calls
    ``core.doctor.run_doctor`` and feeds its report into the engine."""
    parser, fmod = _make_parser()
    args = parser.parse_args(
        ["forensics", "anomaly", "10.99.99.99", "--format", "json", "--quick"]
    )

    async def fake_run_doctor(target, mode="full", timeout=20.0, **kw):
        class _Fake:
            def to_dict(self):
                return {
                    "target_ip": target,
                    "checks": [
                        {
                            "name": "preflight",
                            "status": "blocker",
                            "evidence": {
                                "firmware_type": "vnish",
                                "dspic_probe": {"0x20": "0x86"},
                            },
                        }
                    ],
                }

        return _Fake()

    buf = io.StringIO()
    with redirect_stdout(buf):
        with patch(
            "dcent_toolbox.core.doctor.run_doctor",
            side_effect=fake_run_doctor,
        ):
            with pytest.raises(SystemExit) as exc:
                fmod._dispatch(args)
    payload = json.loads(buf.getvalue())
    fired = {f["rule_id"] for f in payload["findings"]}
    assert "dspic-fw-86-degraded" in fired
    # high severity → exit 1
    assert exc.value.code == 1


def test_cli_anomaly_requires_target_or_report():
    parser, fmod = _make_parser()
    args = parser.parse_args(["forensics", "anomaly", "--format", "json"])
    with pytest.raises(SystemExit) as exc:
        fmod._dispatch(args)
    assert exc.value.code == 2


def test_cli_include_env_pulls_dcent_gates(monkeypatch, tmp_path: Path):
    parser, fmod = _make_parser()
    cache = tmp_path / "doctor.json"
    cache.write_text(json.dumps({"target_ip": "x", "checks": []}), encoding="utf-8")
    monkeypatch.setenv("DCENT_AM3_BB_ENABLE_FAST_UART", "1")
    args = parser.parse_args(
        [
            "forensics",
            "anomaly",
            "--doctor-report",
            str(cache),
            "--include-env",
            "--format",
            "json",
        ]
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        with pytest.raises(SystemExit):
            fmod._dispatch(args)
    payload = json.loads(buf.getvalue())
    fired = {f["rule_id"] for f in payload["findings"]}
    # Env-gate must have made the rule fire.
    assert "fastuart-handoff-incomplete" in fired


def test_forensics_registered_in_commands():
    from dcent_toolbox.cli.commands import COMMANDS
    from dcent_toolbox.cli.commands import forensics as fmod

    assert fmod in COMMANDS, "forensics module must be registered in COMMANDS"


def test_anomaly_finding_round_trips_through_json():
    f = AnomalyFinding(
        rule_id="x",
        title="t",
        wave="w",
        severity=Severity.HIGH,
        finding="f",
        remediation="r",
        references=["a"],
        matched_paths=["p"],
    )
    d = f.to_dict()
    j = json.loads(json.dumps(d))
    assert j["severity"] == "high"
    assert j["matched_paths"] == ["p"]
