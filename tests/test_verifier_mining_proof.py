"""Tests for the Phase 4H mining-proof verifier.

The verifier (``dcent_toolbox.core.verifier``) parses two on-miner JSON
artifacts:

  * ``/var/lib/dcentrald/state.json``  — runtime counters/timestamps
  * ``/tmp/s99verify.json``            — Phase 4A V1..V14 proof matrix
                                          (schema v2)

It must classify each install as PROVEN / PARTIAL / FAILED /
UNVERIFIABLE and apply three time-budget checks beyond the legacy
PID/HTTP gate:

  * chain enum within 60s
  * first nonce within 120s
  * first accepted share within 180s

Coverage below uses the Phase 4A test fixtures shipped at
dcentos/scripts/test/s99verify_fixtures/*.state.json plus
hand-rolled synthetic fixtures for the failure modes the milestone logs
don't capture.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.core.verifier import (
    DEFAULT_CHAIN_ENUM_BUDGET_S,
    DEFAULT_FIRST_NONCE_BUDGET_S,
    DEFAULT_FIRST_SHARE_BUDGET_S,
    DEFAULT_PARTIAL_YIELD_FLOORS,
    CheckOutcome,
    MiningProofStatus,
    has_failures,
    next_action,
    parse_s99verify_json,
    parse_state_json,
    status_emoji,
    status_explanation,
    verify_mining_proof,
)


# ---------------------------------------------------------------------------
# fixture loaders
# ---------------------------------------------------------------------------

# parents[2] is `projects/`. Phase 4A's S99verify fixtures live under
# `dcentos/scripts/test/s99verify_fixtures/`.
PHASE4A_FIXTURES_DIR = (
    Path(__file__).resolve().parents[2]
    / "dcentos"
    / "scripts"
    / "test"
    / "s99verify_fixtures"
)


def _load_fixture(name: str) -> str:
    fixture_path = PHASE4A_FIXTURES_DIR / name
    if not fixture_path.exists():
        pytest.skip(
            f"Phase 4A fixture not present in this checkout: {fixture_path}"
        )
    return fixture_path.read_text(encoding="utf-8")


# Synthetic s99verify.json builder. The real on-miner script writes the
# checks list; the verifier only cares about ``version``, ``all_passed``,
# ``board_family``, ``board_target``, ``platform``, and the per-check
# ``id``/``passed`` pairs.
def _make_s99verify_json(
    *,
    all_passed: bool = True,
    failures: list[str] | None = None,
    board_family: str = "zynq-bm3-am2",
    board_target: str = "am2-s19jpro-zynq",
    platform: str = "am2",
    version: int = 2,
) -> str:
    failures = list(failures or [])
    checks = []
    for i in range(1, 15):
        cid = f"V{i}"
        checks.append({"id": cid, "passed": cid not in failures, "detail": ""})
    return json.dumps(
        {
            "version": version,
            "all_passed": all_passed,
            "board_target": board_target,
            "board_family": board_family,
            "platform": platform,
            "timestamp": "2026-05-15T00:00:00Z",
            "checks": checks,
        }
    )


# ---------------------------------------------------------------------------
# PROVEN — happy path against every fixture family
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "fixture_name,platform,expected_floor_satisfied",
    [
        ("zynq_cold_boot_ok.state.json", "am2", True),
        ("bb_cold_boot_ok.state.json", "am3-bb", True),
        ("cv1835_cold_boot_ok.state.json", "cv1835", True),
    ],
)
def test_proven_against_phase4a_fixtures(
    fixture_name: str, platform: str, expected_floor_satisfied: bool
) -> None:
    """Every Phase 4A happy-path fixture must classify as PROVEN when
    paired with an all_passed=true s99verify.json."""
    state_text = _load_fixture(fixture_name)
    s99 = _make_s99verify_json(
        all_passed=True,
        board_family=json.loads(state_text)["board_family"],
        board_target=json.loads(state_text)["board_target"],
        platform=platform,
    )
    v = verify_mining_proof(state_text, s99)
    assert v.status == MiningProofStatus.PROVEN, v.to_dict()
    assert all(c.outcome == CheckOutcome.PASS for c in v.checks)
    assert v.all_v14_passed is True
    assert not has_failures(v)


def test_s21_phase4a_fixture_cannot_be_mining_proven() -> None:
    """S21 is not a completed customer first-install. Green timestamps
    are not DCENT_OS mining-PROVEN."""
    state_text = _load_fixture("aml_nopic_ok.state.json")
    payload = json.loads(state_text)
    s99 = _make_s99verify_json(
        all_passed=True,
        board_family=payload["board_family"],
        board_target=payload["board_target"],
        platform="am3-aml",
    )
    v = verify_mining_proof(state_text, s99)
    assert v.status != MiningProofStatus.PROVEN
    assert v.status == MiningProofStatus.UNVERIFIABLE


def test_proven_emits_per_check_observed_seconds():
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    s99 = _make_s99verify_json(all_passed=True)
    v = verify_mining_proof(state_text, s99)
    obs = {c.name: c.observed_seconds for c in v.checks}
    # Zynq fixture: handshake at +15s, first nonce at +45s, share at +95s.
    assert obs["chain_enum"] == pytest.approx(15.0)
    assert obs["first_nonce"] == pytest.approx(45.0)
    assert obs["first_share"] == pytest.approx(95.0)


# ---------------------------------------------------------------------------
# PARTIAL — chain enum + nonce + share PASS but a V11/V12/V13/V14 failed
# ---------------------------------------------------------------------------


def test_partial_when_v14_failed_but_phase4h_green():
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    s99 = _make_s99verify_json(all_passed=False, failures=["V11"])
    v = verify_mining_proof(state_text, s99)
    assert v.status == MiningProofStatus.PARTIAL
    assert v.v14_failures == ["V11"]
    assert all(c.outcome == CheckOutcome.PASS for c in v.checks)


def test_partial_when_no_s99verify_json_supplied():
    """No s99verify.json => we cannot certify V11..V14 => PARTIAL even
    if all Phase 4H checks pass."""
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    v = verify_mining_proof(state_text, None)
    assert v.status == MiningProofStatus.PARTIAL
    assert v.all_v14_passed is None
    assert all(c.outcome == CheckOutcome.PASS for c in v.checks)


# ---------------------------------------------------------------------------
# FAILED — explicit per-check failure modes
# ---------------------------------------------------------------------------


def test_unsupported_s99verify_version_cannot_produce_proven():
    """Unsupported S99verify schema metadata is informative only; it
    must not promote green Phase 4H checks to PROVEN."""
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    s99 = _make_s99verify_json(all_passed=True, version=99)
    v = verify_mining_proof(state_text, s99)
    assert v.status == MiningProofStatus.PARTIAL
    assert v.all_v14_passed is None
    assert any("unsupported" in e for e in v.parse_errors)


def test_inconsistent_s99verify_all_passed_true_with_failure_is_partial():
    """If all_passed=true conflicts with a failed V-check, do not emit
    PROVEN."""
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    s99 = _make_s99verify_json(all_passed=True, failures=["V11"])
    v = verify_mining_proof(state_text, s99)
    assert v.status == MiningProofStatus.PARTIAL
    assert v.all_v14_passed is False
    assert v.v14_failures == ["V11"]
    assert any("inconsistent" in e for e in v.parse_errors)


def test_unknown_check_status_cannot_produce_proven():
    """CE-023: all_passed=true but a safety check with an unknown/null (or
    missing) ``passed`` must NOT certify PROVEN. Unknown != pass -> PARTIAL."""
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    # passed: null on the V12 thermal-supervisor safety check
    s99 = json.loads(_make_s99verify_json(all_passed=True))
    for c in s99["checks"]:
        if c["id"] == "V12":
            c["passed"] = None
    v = verify_mining_proof(state_text, json.dumps(s99))
    assert v.status == MiningProofStatus.PARTIAL
    assert v.all_v14_passed is False
    assert any(("unknown" in e or "indeterminate" in e) for e in v.parse_errors)

    # Missing 'passed' key entirely is also unknown, not a pass.
    s99b = json.loads(_make_s99verify_json(all_passed=True))
    for c in s99b["checks"]:
        if c["id"] == "V12":
            del c["passed"]
    vb = verify_mining_proof(state_text, json.dumps(s99b))
    assert vb.status == MiningProofStatus.PARTIAL
    assert vb.all_v14_passed is False


def test_failed_chain_enum_below_floor():
    """unique_chip_replies=10 is below the am2 default floor of 22."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["unique_chip_replies"] = 10
    state["chips_active"] = 10
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    assert v.status == MiningProofStatus.FAILED
    chain = [c for c in v.checks if c.name == "chain_enum"][0]
    assert chain.outcome == CheckOutcome.FAIL
    assert "below" in chain.detail.lower() or "<" in chain.detail


def test_failed_chain_enum_above_floor_but_handshake_late():
    """Yield above floor, but handshake delta > 60s -> FAIL."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["stratum_handshake_complete_unix"] = state["dcentrald_started_unix"] + 90
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    assert v.status == MiningProofStatus.FAILED
    chain = [c for c in v.checks if c.name == "chain_enum"][0]
    assert chain.outcome == CheckOutcome.FAIL


def test_failed_first_nonce_timeout():
    """First nonce delta > 120s -> FAIL on first_nonce, share is
    still observed (later than nonce in time)."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["first_nonce_unix"] = state["dcentrald_started_unix"] + 200
    state["first_accepted_share_unix"] = state["dcentrald_started_unix"] + 250
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    assert v.status == MiningProofStatus.FAILED
    nonce = [c for c in v.checks if c.name == "first_nonce"][0]
    assert nonce.outcome == CheckOutcome.FAIL
    assert nonce.observed_seconds == pytest.approx(200.0)


def test_failed_first_share_timeout():
    """First share delta > 180s -> FAIL."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["first_accepted_share_unix"] = state["dcentrald_started_unix"] + 250
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    assert v.status == MiningProofStatus.FAILED
    share = [c for c in v.checks if c.name == "first_share"][0]
    assert share.outcome == CheckOutcome.FAIL


def test_failed_first_nonce_missing_emits_timeout():
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state.pop("first_nonce_unix")
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    assert v.status == MiningProofStatus.FAILED
    nonce = [c for c in v.checks if c.name == "first_nonce"][0]
    assert nonce.outcome == CheckOutcome.TIMEOUT


def test_negative_delta_classified_as_fail():
    """If end < start, the verifier must NOT report PASS — clock skew
    is itself a fail signal."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["first_nonce_unix"] = state["dcentrald_started_unix"] - 5
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    nonce = [c for c in v.checks if c.name == "first_nonce"][0]
    assert nonce.outcome == CheckOutcome.FAIL
    assert "negative" in nonce.detail.lower() or "skew" in nonce.detail.lower()


# ---------------------------------------------------------------------------
# UNVERIFIABLE — missing/malformed artifacts
# ---------------------------------------------------------------------------


def test_chain_enum_missing_timing_is_unverifiable_not_pass():
    """Yield above floor is not enough for the V7 time-budget proof.
    Missing handshake timing keeps the verdict conservative."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state.pop("stratum_handshake_complete_unix")
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(all_passed=True))
    assert v.status == MiningProofStatus.UNVERIFIABLE
    chain = [c for c in v.checks if c.name == "chain_enum"][0]
    assert chain.outcome == CheckOutcome.UNVERIFIABLE
    assert "timing is unverifiable" in chain.detail


def test_unverifiable_when_state_json_missing():
    v = verify_mining_proof(None, None)
    assert v.status == MiningProofStatus.UNVERIFIABLE
    assert any("not supplied" in e or "missing" in e for e in v.parse_errors)


def test_unverifiable_when_state_json_empty():
    v = verify_mining_proof("", None)
    assert v.status == MiningProofStatus.UNVERIFIABLE
    assert any("empty" in e for e in v.parse_errors)


def test_unverifiable_when_state_json_malformed():
    v = verify_mining_proof("{not valid json", None)
    assert v.status == MiningProofStatus.UNVERIFIABLE
    assert any("malformed" in e for e in v.parse_errors)


def test_unverifiable_when_state_json_not_object():
    v = verify_mining_proof("[1, 2, 3]", None)
    assert v.status == MiningProofStatus.UNVERIFIABLE
    assert any("not a JSON object" in e for e in v.parse_errors)


def test_unverifiable_when_no_timestamps_at_all():
    state = {
        "board_family": "zynq-bm3-am2",
        "platform": "am2",
        "unique_chip_replies": 28,
    }
    v = verify_mining_proof(json.dumps(state), None)
    # No dcentrald_started_unix => every temporal check is unverifiable
    # => status UNVERIFIABLE (no fails, only unverifiables).
    assert v.status == MiningProofStatus.UNVERIFIABLE


# ---------------------------------------------------------------------------
# s99verify.json parser corner cases
# ---------------------------------------------------------------------------


def test_parse_s99verify_unsupported_version_records_error():
    text = json.dumps({"version": 99, "all_passed": True, "checks": []})
    parsed, errs = parse_s99verify_json(text)
    assert parsed is not None
    assert any("unsupported" in e for e in errs)


def test_parse_s99verify_v1_accepted():
    text = json.dumps({"version": 1, "all_passed": True, "checks": []})
    parsed, errs = parse_s99verify_json(text)
    assert parsed is not None
    assert errs == []


def test_parse_state_json_empty_returns_none():
    parsed, errs = parse_state_json("")
    assert parsed is None
    assert errs != []


# ---------------------------------------------------------------------------
# Per-family floor lookup
# ---------------------------------------------------------------------------


def test_s19k_operator_80_override_is_still_refused():
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["unique_chip_replies"] = 80
    v = verify_mining_proof(
        json.dumps(state),
        _make_s99verify_json(
            all_passed=True,
            board_family="amlogic",
            board_target="amlogic-s19k",
            platform="amlogic",
        ),
        partial_yield_floor=80,
    )
    assert v.status != MiningProofStatus.PROVEN
    chain = next(c for c in v.checks if c.name == "chain_enum")
    assert chain.outcome == CheckOutcome.UNVERIFIABLE


def test_blank_identity_green_artifacts_cannot_be_mining_proven():
    state = {
        "unique_chip_replies": 126,
        "dcentrald_started_unix": 1000,
        "stratum_handshake_complete_unix": 1015,
        "first_nonce_unix": 1045,
        "first_accepted_share_unix": 1095,
    }
    s99 = {
        "version": 2,
        "all_passed": True,
        "checks": [
            {"id": f"V{i}", "passed": True, "detail": ""} for i in range(1, 15)
        ],
    }
    v = verify_mining_proof(json.dumps(state), json.dumps(s99))
    assert v.status != MiningProofStatus.PROVEN
    assert v.status == MiningProofStatus.UNVERIFIABLE
    assert v.board_target == ""
    assert v.parse_errors


def test_am2_s19_artifact_cannot_be_mining_proven():
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["board_target"] = "am2-s19"
    state["board_family"] = "am2"
    state["unique_chip_replies"] = 80
    v = verify_mining_proof(
        json.dumps(state),
        _make_s99verify_json(
            all_passed=True,
            board_family="am2",
            board_target="am2-s19",
            platform="am2",
        ),
    )
    assert v.status != MiningProofStatus.PROVEN
    assert v.status == MiningProofStatus.UNVERIFIABLE
    assert any("first_install" in err or "unique" in err.lower() for err in v.parse_errors)


def test_s19k_does_not_inherit_s21_amlogic_80_floor():
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["unique_chip_replies"] = 80
    state["board_target"] = "amlogic-s19k"
    state["board_family"] = "amlogic"
    state["platform"] = "amlogic"
    v = verify_mining_proof(
        json.dumps(state),
        _make_s99verify_json(
            all_passed=True,
            board_family="amlogic",
            board_target="amlogic-s19k",
            platform="amlogic",
        ),
    )
    assert v.status != MiningProofStatus.PROVEN
    chain = next(c for c in v.checks if c.name == "chain_enum")
    assert chain.outcome == CheckOutcome.UNVERIFIABLE
    assert "s19k" in chain.detail.lower() or "80" in chain.detail


def test_yield_floor_table_pins_per_family_defaults():
    assert DEFAULT_PARTIAL_YIELD_FLOORS["am1"] == 60
    assert DEFAULT_PARTIAL_YIELD_FLOORS["am2"] == 22
    assert DEFAULT_PARTIAL_YIELD_FLOORS["am3-bb"] == 3
    assert DEFAULT_PARTIAL_YIELD_FLOORS["am3-aml"] == 80
    assert DEFAULT_PARTIAL_YIELD_FLOORS["cv1835"] == 50


def test_floor_override_takes_priority():
    """Passing partial_yield_floor explicitly overrides the family default."""
    state = json.loads(_load_fixture("zynq_cold_boot_ok.state.json"))
    state["unique_chip_replies"] = 30  # below floor=80
    v = verify_mining_proof(
        json.dumps(state),
        _make_s99verify_json(all_passed=True),
        partial_yield_floor=80,
    )
    assert v.status == MiningProofStatus.FAILED


def test_am3_bb_chains_based_floor():
    """AM3-BB reports chains_active rather than a high chip count; the
    am3-bb floor is 3 chains."""
    state = json.loads(_load_fixture("bb_cold_boot_ok.state.json"))
    # Drop chips count to force chains-based comparator
    state.pop("unique_chip_replies")
    state.pop("chips_active")
    state["chains_active"] = 3
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(
        all_passed=True,
        platform="am3-bb",
        board_family="am3-bb-s19jpro",
        board_target="am3-bb-s19jpro",
    ))
    chain = [c for c in v.checks if c.name == "chain_enum"][0]
    assert chain.outcome == CheckOutcome.PASS


def test_am3_bb_below_chain_floor_fails():
    state = json.loads(_load_fixture("bb_cold_boot_ok.state.json"))
    state.pop("unique_chip_replies")
    state.pop("chips_active")
    state["chains_active"] = 1
    v = verify_mining_proof(json.dumps(state), _make_s99verify_json(
        all_passed=True,
        platform="am3-bb",
        board_family="am3-bb-s19jpro",
        board_target="am3-bb-s19jpro",
    ))
    chain = [c for c in v.checks if c.name == "chain_enum"][0]
    assert chain.outcome == CheckOutcome.FAIL


# ---------------------------------------------------------------------------
# to_dict() / JSON round-trip
# ---------------------------------------------------------------------------


def test_to_dict_emits_enum_string_values():
    state_text = _load_fixture("zynq_cold_boot_ok.state.json")
    v = verify_mining_proof(state_text, _make_s99verify_json(all_passed=True))
    d = v.to_dict()
    assert d["status"] == "proven"
    assert d["status_explanation"].startswith("PROVEN:")
    assert d["next_action"]
    assert all(c["outcome"] == "pass" for c in d["checks"])
    # Round-trip the dict through JSON to confirm it's serializable.
    json.dumps(d)


def test_status_explanation_and_next_action_are_conservative():
    v = verify_mining_proof(None, None)
    assert "UNVERIFIABLE" in status_explanation(v)
    assert "rerun verify-mining" in next_action(v)


def test_status_emoji_covers_every_status():
    for status in MiningProofStatus:
        assert status_emoji(status)


# ---------------------------------------------------------------------------
# CLI argparse smoke test — verify-mining subcommand is registered
# ---------------------------------------------------------------------------


def test_verify_mining_argparse_has_target_and_flags():
    from dcent_toolbox.cli.commands import verify_mining as vm

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    vm.register(subparsers)
    ns = parser.parse_args(
        [
            "verify-mining",
            "203.0.113.109",
            "--wait",
            "120",
            "--chain-enum-budget-s",
            "60",
            "--first-nonce-budget-s",
            "120",
            "--first-share-budget-s",
            "180",
            "--state-json",
            "/tmp/fake-state.json",
            "--s99verify-json",
            "/tmp/fake-s99verify.json",
        ]
    )
    assert ns.target == "203.0.113.109"
    assert ns.wait == 120
    assert ns.chain_enum_budget_s == 60
    assert ns.first_nonce_budget_s == 120
    assert ns.first_share_budget_s == 180
    assert ns.state_json == "/tmp/fake-state.json"
    assert ns.s99verify_json == "/tmp/fake-s99verify.json"


def test_verify_mining_real_cli_accepts_trailing_json_alias():
    """The capstone runbook uses ``verify-mining ... --json``.

    That alias is injected by the top-level command registry rather than by
    ``verify_mining.register()`` itself, so pin the real CLI shape here.
    """
    from dcent_toolbox.cli.commands import register_all
    from dcent_toolbox.cli.common import add_global_args

    parser = argparse.ArgumentParser(prog="dcent")
    add_global_args(parser)
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)

    ns = parser.parse_args(
        [
            "verify-mining",
            "203.0.113.109",
            "--wait",
            "180",
            "--json",
        ]
    )
    assert ns.command == "verify-mining"
    assert ns.target == "203.0.113.109"
    assert ns.wait == 180
    assert ns.output_format == "json"


def test_verify_mining_defaults_match_phase_4h_budgets():
    from dcent_toolbox.cli.commands import verify_mining as vm

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    vm.register(subparsers)
    ns = parser.parse_args(["verify-mining", "192.168.1.50"])
    assert ns.wait == 0
    assert ns.chain_enum_budget_s == DEFAULT_CHAIN_ENUM_BUDGET_S
    assert ns.first_nonce_budget_s == DEFAULT_FIRST_NONCE_BUDGET_S
    assert ns.first_share_budget_s == DEFAULT_FIRST_SHARE_BUDGET_S
    assert ns.partial_yield_floor is None
    assert ns.state_json is None
    assert ns.s99verify_json is None


def _vm_args(tmp_path, output_format):
    state_path = tmp_path / "state.json"
    s99_path = tmp_path / "s99verify.json"
    state_path.write_text(_load_fixture("zynq_cold_boot_ok.state.json"), encoding="utf-8")
    s99_path.write_text(_make_s99verify_json(all_passed=True), encoding="utf-8")
    return argparse.Namespace(
        target="203.0.113.109",
        wait=0,
        password=None,
        timeout=15.0,
        state_json=str(state_path),
        s99verify_json=str(s99_path),
        chain_enum_budget_s=DEFAULT_CHAIN_ENUM_BUDGET_S,
        first_nonce_budget_s=DEFAULT_FIRST_NONCE_BUDGET_S,
        first_share_budget_s=DEFAULT_FIRST_SHARE_BUDGET_S,
        partial_yield_floor=None,
        output_format=output_format,
    )


def test_verify_mining_json_mode_emits_single_json_document(tmp_path, capsys):
    """`--json` yields a single parseable JSON proof document on stdout."""
    from dcent_toolbox.cli.commands import verify_mining as vm

    with pytest.raises(SystemExit) as exc:
        vm.run(_vm_args(tmp_path, "json"))
    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verification"]["status"] == "proven"


def test_verify_mining_csv_mode_is_documented_error_not_json(tmp_path, capsys):
    """M-tbx-3: csv mode on the single-host proof report must NOT silently
    masquerade as JSON. It must be a documented csv-unsupported error to
    stderr with a nonzero exit (the CLI-1 / PB-10 --format contract)."""
    from dcent_toolbox.cli.commands import verify_mining as vm

    with pytest.raises(SystemExit) as exc:
        vm.run(_vm_args(tmp_path, "csv"))
    assert exc.value.code == 2
    captured = capsys.readouterr()
    assert "csv" in captured.err.lower()
    # Nothing parseable was emitted on stdout (no JSON masquerade).
    assert captured.out.strip() == ""
