# SPDX-License-Identifier: GPL-3.0-only
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys

import pytest

DOC = Path(__file__).resolve().parents[3] / "internal development notes"
sys.path.insert(0, str(DOC))
from check_receipt import historical, candidate


def test_historical_qualification_matches_successful_cohort():
    historical(json.loads((DOC / "s23e-retained-idle.json").read_text()))


@pytest.mark.parametrize("field,value", [("age_ms", 399), ("temp_c", False)])
def test_historical_zero_requires_the_recorded_sample(field, value):
    record = json.loads((DOC / "s23e-retained-idle.json").read_text())
    record["guest"]["observed"]["zero"][field] = value
    with pytest.raises(ValueError, match="guest observations"):
        historical(record)


@pytest.mark.parametrize("fault,reason", [
    ("stale_reading", "fresh"), ("invented_time", "invalid"),
    ("index", "input_index_sha256"), ("guest_result", "guest_result_sha256"), ("bootargs", "role digest"),
    ("digest", "role digest"), ("sibling", "cohort"), ("observation", "invalid"), ("current", "scope"),
])
def test_historical_one_fault(fault, reason):
    record = json.loads((DOC / "s23e-retained-idle.json").read_text())
    if fault == "stale_reading":
        record["guest"]["observed"]["fresh"]["age_ms"] = 6001
    if fault == "invented_time":
        record["guest"]["observed"]["invalid"]["age_ms"] = 0
    if fault == "index":
        record["input_index_sha256"] = "f" * 64
    if fault == "guest_result":
        record["guest_result_sha256"] = "e" * 64
    if fault == "bootargs":
        del record["roles"]["BOOTARGS.txt"]
    if fault == "digest":
        record["roles"]["thermal-model.raw"] = "a" * 64
    if fault == "sibling":
        record["cohort"] = "model.JEa2SKZ0"
    if fault == "observation":
        del record["guest"]["observed"]["invalid"]
    if fault == "current":
        record["scope"] = "release candidate"
    with pytest.raises(ValueError, match=reason):
        historical(record)


def candidate_fixture(channel="experimental"):
    # Schema exercise only. The WP-23 oracle and WP-40 machine supply real results.
    binding = dict(candidate_sha256="1"*64, daemon_sha256="2"*64, member_sha256="3"*64,
                   boot_roles_sha256="4"*64, board_target="am2-s23e-u2h",
                   selector="U2HB83601", route="sd-trial", channel=channel)
    verified, refs = {}, {}
    for gate in ("WP-33", "WP-33s", "RG-16", "RG-17", "RG-36", "WP-41", "RG-15"):
        if channel == "lab-preview" and gate == "RG-15":
            continue
        row = dict(binding=deepcopy(binding), gate=gate, passed=True)
        if gate == "RG-17":
            row.update(owner_census_complete=True, armed_panic_off=True,
                       unarmed_noop=True, eeprom_write_denied=True)
        if gate == "RG-36":
            row.update(idle_without_pool=True, pool_save_dispatch=True,
                       restart_dispatch=True, revocation_under_load=True)
        if gate == "WP-41":
            row.update(terminal_off_before_fan=True, home_pwm_within_30=True, applicable_faults_passed=True)
        if gate == "WP-33":
            row.update(matrix_passed=True, reproduction_passed=True)
        if gate == "WP-33s":
            row.update(operator_custody_signature_verified=True)
        if gate == "RG-16":
            row.update(accepted_headers=[c * 160 for c in "abc"], nonzero_in_mask=True, independent_oracle=True)
        if gate == "RG-15":
            row.update(daemon_started=True, api_status=200, rss_bytes=512, budget_bytes=1024)
        digest = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        refs[gate], verified[digest] = digest, row
    return dict(schema="dcent.b6.candidate-packet.v1", binding=binding, receipts=refs), verified


@pytest.mark.parametrize("channel", ["experimental", "beta", "lab-preview"])
def test_candidate_joins_its_channel_receipts(channel):
    packet, verified = candidate_fixture(channel)
    assert candidate(packet, verified) == "joined candidate evidence"


@pytest.mark.parametrize("fault,reason", [
    ("stale", "RG-16"), ("sibling", "RG-16"), ("count", "accepted shares"),
    ("duplicate", "accepted shares"), ("versions", "accepted shares"), ("accept_all", "accepted shares"),
    ("missing_boot", "applicable receipts"), ("rss", "exact-image boot"), ("missing_cut", "RG-17"),
])
def test_candidate_refuses_one_fault(fault, reason):
    packet, verified = candidate_fixture()
    trace = verified[packet["receipts"]["RG-16"]]
    if fault == "stale":
        trace["binding"]["candidate_sha256"] = "f" * 64
    if fault == "sibling":
        trace["binding"]["selector"] = "U2HB83602"
    if fault == "count":
        trace["accepted_headers"].pop()
    if fault == "duplicate":
        trace["accepted_headers"][0] = trace["accepted_headers"][1]
    if fault == "versions":
        trace["nonzero_in_mask"] = False
    if fault == "accept_all":
        trace["independent_oracle"] = False
    if fault == "missing_boot":
        del packet["receipts"]["RG-15"]
    if fault == "rss":
        verified[packet["receipts"]["RG-15"]]["rss_bytes"] = 1025
    if fault == "missing_cut":
        del verified[packet["receipts"]["RG-17"]]
    with pytest.raises(ValueError, match=reason):
        candidate(packet, verified)


def test_candidate_refuses_a_replayed_accept_even_after_three_distinct_headers():
    packet, verified = candidate_fixture()
    trace = verified.pop(packet["receipts"]["RG-16"])
    headers = trace["accepted_headers"]
    headers.append(headers[0])
    # Bind the changed summary to its real digest so only the replay can refuse it.
    encoded = json.dumps(trace, sort_keys=True).encode()
    digest = hashlib.sha256(encoded).hexdigest()
    packet["receipts"]["RG-16"] = digest
    verified[digest] = encoded
    with pytest.raises(ValueError, match="accepted shares"):
        candidate(packet, verified)


@pytest.mark.parametrize("gate,field", [
    ("RG-17", "armed_panic_off"), ("RG-17", "eeprom_write_denied"), ("RG-17", "unarmed_noop"),
    ("RG-36", "idle_without_pool"), ("RG-36", "pool_save_dispatch"), ("RG-36", "restart_dispatch"),
    ("RG-36", "revocation_under_load"), ("WP-41", "terminal_off_before_fan"),
    ("WP-41", "home_pwm_within_30"), ("WP-33", "reproduction_passed"),
    ("WP-33s", "operator_custody_signature_verified"),
])
def test_missing_qualified_behavior_prevents_candidate_join(gate, field):
    packet, verified = candidate_fixture()
    del verified[packet["receipts"][gate]][field]
    with pytest.raises(ValueError, match=gate + " controls"):
        candidate(packet, verified)

def test_optional_lab_boot_receipt_is_checked_when_supplied():
    packet, verified = candidate_fixture("lab-preview")
    boot = dict(binding=dict(packet["binding"]), gate="RG-15", passed=True,
                daemon_started=True, api_status=200, rss_bytes=800, budget_bytes=1024)
    digest = hashlib.sha256(json.dumps(boot, sort_keys=True).encode()).hexdigest()
    packet["receipts"]["RG-15"], verified[digest] = digest, boot
    assert candidate(packet, verified) == "joined candidate evidence"
    boot["api_status"] = 503
    with pytest.raises(ValueError, match="exact-image boot"):
        candidate(packet, verified)

def test_changed_reviewed_bytes_refuse_even_if_every_gate_field_still_passes():
    packet, verified = candidate_fixture()
    digest = packet["receipts"]["RG-15"]
    original = json.dumps(verified[digest], sort_keys=True).encode()
    verified[digest] = original
    assert candidate(packet, verified) == "joined candidate evidence"
    verified[digest] = original + b" "
    with pytest.raises(ValueError, match="RG-15 digest"):
        candidate(packet, verified)
