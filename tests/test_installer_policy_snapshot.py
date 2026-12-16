"""Per-enumeration policy reuse, freshness and fail-closed regressions."""
from __future__ import annotations

from dataclasses import replace
import json

import pytest

from dcent_toolbox.core import dcentos_install_matrix as matrix
from dcent_toolbox.core import installer


@pytest.fixture
def public_policy_rows():
    # The ordinary shipped typed policy is sufficient; no ignored/private corpus.
    return matrix.load_enablement_matrix()


@pytest.mark.parametrize("accept_risk", [False, True])
def test_fact_enumeration_loads_one_typed_policy_snapshot(
    monkeypatch, public_policy_rows, accept_risk
):
    calls = []

    def load_current():
        calls.append(None)
        return public_policy_rows

    monkeypatch.setattr(installer, "load_enablement_matrix", load_current)
    facts = installer.iter_install_support_facts(accept_risk=accept_risk)
    assert facts
    assert calls == [None]


@pytest.mark.parametrize("accept_risk", [False, True])
def test_snapshot_result_equals_fresh_standalone_verdicts(
    monkeypatch, public_policy_rows, accept_risk
):
    # Exercise both entry modes over EVERY non-retired original fact.
    # The default verdict path reloads policy.
    original_verdict = installer._install_fact_enablement_verdict
    observed = []
    calls = []

    def load_current():
        calls.append(None)
        return public_policy_rows

    def observe_fact(fact, *, policy_rows=None):
        observed.append(fact)
        return original_verdict(fact, policy_rows=policy_rows)

    monkeypatch.setattr(installer, "load_enablement_matrix", load_current)
    monkeypatch.setattr(installer, "_install_fact_enablement_verdict", observe_fact)
    actual = installer.iter_install_support_facts(accept_risk=accept_risk)
    assert calls == [None]
    expected = []
    for fact in observed:
        verdict = original_verdict(fact)
        if verdict == installer._FACT_ALLOWED or (
            accept_risk and verdict == installer._FACT_RISK_GATED
        ):
            expected.append(fact)
    assert len(calls) == 1 + len(observed)
    assert tuple(expected) == actual
    # Do not assume the current catalog contains a fully refused fact. Use an
    # exact registered denied target and a route outside every policy override.
    s9 = next(fact for fact in observed if fact.route_id == "braiinsos-am1-s9-ubi_replace")
    denied = replace(
        s9, route_id="authored-am1-s9d-policy-refusal", board_target="am1-s9d"
    )
    assert original_verdict(denied, policy_rows=public_policy_rows) == installer._FACT_REFUSED
    assert original_verdict(denied) == installer._FACT_REFUSED
    assert installer._install_fact_allowed_by_enablement(
        denied, accept_risk=accept_risk, policy_rows=public_policy_rows
    ) is False


def test_each_enumeration_reloads_changed_valid_public_policy(
    monkeypatch, tmp_path, public_policy_rows
):
    document = json.loads(matrix.bundled_enablement_matrix_path().read_text())
    for row in document["targets"]:
        if row["board_target"] == "am1-s9":
            row["install_authorization"] = "denied"
            row["public_beta_install"] = False
            row["persistent_update_allowed"] = False
    changed_path = tmp_path / "changed-public-policy.json"
    changed_path.write_text(json.dumps(document))
    changed = matrix.load_enablement_matrix(changed_path)
    policies = iter((public_policy_rows, changed, public_policy_rows))
    calls = []

    def load_current():
        calls.append(None)
        return next(policies)

    monkeypatch.setattr(installer, "load_enablement_matrix", load_current)
    first = installer.iter_install_support_facts()
    second = installer.iter_install_support_facts()
    third = installer.iter_install_support_facts()
    route = "braiinsos-am1-s9-ubi_replace"
    assert route in {fact.route_id for fact in first}
    assert route not in {fact.route_id for fact in second}
    assert first == third
    assert calls == [None, None, None]


@pytest.mark.parametrize("accept_risk", [False, True])
def test_corrupt_policy_refuses_all_facts_including_evidence_signposts(
    monkeypatch, tmp_path, public_policy_rows, accept_risk
):
    assert installer.iter_install_support_facts(accept_risk=accept_risk)
    corrupt = tmp_path / "corrupt-public-policy.json"
    corrupt.write_text('{"schema":4,"targets":[]}')
    calls = []

    def load_corrupt():
        calls.append(None)
        return matrix.load_enablement_matrix(corrupt)

    monkeypatch.setattr(installer, "load_enablement_matrix", load_corrupt)
    assert installer.iter_install_support_facts(accept_risk=accept_risk) == ()
    assert calls == [None]


def test_standalone_verdict_helpers_still_reload_current_policy(
    monkeypatch, public_policy_rows
):
    fact = next(
        fact for fact in installer.iter_install_support_facts()
        if fact.route_id == "braiinsos-am1-s9-ubi_replace"
    )
    calls = []

    def load_current():
        calls.append(None)
        return public_policy_rows

    monkeypatch.setattr(installer, "load_enablement_matrix", load_current)
    assert installer._install_fact_allowed_by_enablement(fact) is True
    assert installer.install_fact_is_risk_gated(fact) is False
    assert calls == [None, None]
