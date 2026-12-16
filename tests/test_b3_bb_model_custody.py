"""Bind the six held BB volatile-model observations to the Toolbox selector."""
import json
from pathlib import Path

import pytest
from dcent_toolbox.core.am3_bb_reference_model import select_profile


FIXTURE = (Path(__file__).resolve().parents[2] / "dcentos/dcentrald/dcentrald/tests/fixtures"
           / "b3_bm1366_bb_profiles.json")
ROWS = json.loads(FIXTURE.read_text())


@pytest.mark.parametrize("row", ROWS, ids=[row["selector"] for row in ROWS])
def test_held_idle_marker_matches_exact_profile(row):
    selector = row["selector"]
    profile = select_profile(row["target"], selector)
    assert profile.hashboard == selector
    marker = row["marker"]
    assert (marker["profile"], marker["hashboard"]) == (profile.target, profile.hashboard)
    assert (marker["asic"], marker["expected_asics_per_chain"]) == (profile.asic, profile.asics_per_chain)
    assert marker["state"] == "volatile_idle" and marker["detected_chains"] == marker["hashrate_hs"] == 0
    assert row["profile_evidence"]["topology"] == profile.topology
    crossed = "am3-bb-s19xp" if profile.target == "am3-bb-s19kpro" else "am3-bb-s19kpro"
    with pytest.raises(ValueError, match="does not belong"):
        select_profile(crossed, selector)
    for sibling in ROWS:
        if sibling["selector"] != selector:
            assert row["raw_sha256"] != sibling["raw_sha256"]
            assert row["gzip_sha256"] != sibling["gzip_sha256"]
            other = select_profile(sibling["target"], sibling["selector"])
            assert profile.marker() != other.marker() and profile.init_sha256 != other.init_sha256
