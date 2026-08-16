# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Honesty locks + shape pins for the Whatsminer install-avenues scoreboard.

The module is a typed knowledge artifact pinned to the held RE corpus:
these tests keep it honest (no executable claims, no device contact,
precedent-never-authority) and keep the row set from drifting silently.
"""

from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.cli.commands.whatsminer_avenues import run as cli_run
from dcent_toolbox.core.whatsminer_install_avenues import (
    STATE_BUILD_PENDING,
    STATE_CONTAINER_PENDING,
    STATE_NO_BUILD_TARGET,
    STATE_PHASE0_PREREQ,
    STATE_REMOVED,
    STATE_SOURCE_TYPED,
    STATE_UNPROVEN,
    WM_SCHEMA_VERSION,
    build_whatsminer_install_avenues,
)

EXPECTED_LANES = {
    "cb6-h616/sd-chipsenima",
    "cb6-h616/sd-imagewty",
    "cb6-h616/api-update-firmware",
    "cb6-h616/uart-console",
    "cb6-h616/fel-usb",
    "cb6-h616/ssh",
    "cb6-h616/source-asicdip",
    "cb-h6os/lanes",
    "bt1000-h3-zynq/lanes",
}

KNOWN_STATES = {
    STATE_BUILD_PENDING,
    STATE_CONTAINER_PENDING,
    STATE_PHASE0_PREREQ,
    STATE_UNPROVEN,
    STATE_REMOVED,
    STATE_SOURCE_TYPED,
    STATE_NO_BUILD_TARGET,
}


@pytest.fixture()
def envelope() -> dict:
    return build_whatsminer_install_avenues()


def test_envelope_honesty_locks(envelope):
    assert envelope["plan_only"] is True
    assert envelope["device_contact"] == "none"
    assert envelope["authorizes_execution"] is False
    assert envelope["schema_version"] == WM_SCHEMA_VERSION


def test_lane_set_pinned(envelope):
    assert {row["lane_id"] for row in envelope["rows"]} == EXPECTED_LANES


def test_every_row_state_known_and_honest(envelope):
    for row in envelope["rows"]:
        assert row["state"] in KNOWN_STATES
        assert "executable" not in row["state"]
        assert row["device_contact"] == "none"
        assert row["authorizes_execution"] is False


def test_no_row_claims_a_working_dcent_install(envelope):
    # The best CB6 rows must say the build is pending, never that an
    # install can run today.
    for row in envelope["rows"]:
        if row["board"] == "cb6-h616" and row["lane_kind"] != "source_dialect":
            assert row["state"] != "research_decoded_no_build_target"


def test_cb6_build_pending_rows_name_the_firmware_phases(envelope):
    build_rows = [r for r in envelope["rows"] if r["state"] == STATE_BUILD_PENDING]
    assert build_rows, "at least one proven-shape lane must exist"
    for row in build_rows:
        assert "Phase 0" in row["missing"]
        assert "Phase 2" in row["missing"]
        assert "Phase 3" in row["missing"]


def test_api_lane_pins_auth_and_container_gap(envelope):
    row = next(r for r in envelope["rows"] if r["lane_id"] == "cb6-h616/api-update-firmware")
    assert row["state"] == STATE_CONTAINER_PENDING
    assert "update_firmware" in row["missing"]
    assert "4028" in row["missing"]
    assert "LUKS" in row["missing"]


def test_ssh_row_is_removed_not_available(envelope):
    row = next(r for r in envelope["rows"] if r["lane_id"] == "cb6-h616/ssh")
    assert row["state"] == STATE_REMOVED


def test_older_boards_are_scope_decisions_not_toolbox_gaps(envelope):
    for lane_id in ("cb-h6os/lanes", "bt1000-h3-zynq/lanes"):
        row = next(r for r in envelope["rows"] if r["lane_id"] == lane_id)
        assert row["state"] == STATE_NO_BUILD_TARGET
        assert "build target" in row["missing"]


def test_incumbent_precedent_is_never_authority(envelope):
    # Every row that names the incumbent ecosystem must carry the
    # precedent-not-authority framing.
    for row in envelope["rows"]:
        text = row["precedence"] if "precedence" in row else row["precedent"]
        if "ASICDip" in text or "ASICDIP" in text.upper():
            assert "precedent, not authority" in text


def test_parity_note_names_the_ecosystem_gap(envelope):
    note = envelope["parity_note"]
    assert "Braiins" in note and "Luxor" in note
    assert "redistribution" in note
    assert "first open-source" in note


def test_firmware_ladder_pins_phase0_as_the_unblock(envelope):
    ladder = envelope["dcentos_side_ladder"]
    assert [step["phase"] for step in ladder] == [0, 1, 2, 3, 4, 5]
    phase0 = ladder[0]
    assert "LUKS" in phase0["gates"]
    assert "unblock" in phase0["status"]


def test_summary_counts_match_rows(envelope):
    total = sum(state["rows"] for state in envelope["summary"].values())
    assert total == len(envelope["rows"])


def test_evidence_cited_for_every_row(envelope):
    for row in envelope["rows"]:
        assert row["evidence"], f"row {row['lane_id']} cites no corpus evidence"


def _args(**kwargs):
    defaults = {"board": "", "lane": "", "output_format": "json"}
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_json_smoke(capsys):
    assert cli_run(_args()) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "whatsminer_install_avenues"
    assert payload["authorizes_execution"] is False


def test_cli_board_filter(capsys):
    assert cli_run(_args(board="cb6-h616")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rows"]
    assert all(row["board"] == "cb6-h616" for row in payload["rows"])


def test_cli_no_match_fails_closed(capsys):
    assert cli_run(_args(board="nonexistent-board")) == 2
