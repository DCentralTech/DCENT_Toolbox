# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The preflight board classifier agrees with the spine across the whole fleet.

The install/recovery path gates on `preflight.detect_board_family` /
`detect_board_target` — a fuzzy model/HWID/SoC matcher that is brick-critical and
byte-for-byte-preservation-sensitive. This drives it with the SIMULATOR's real
GATHER_STATE output for every SSH-capable supported SKU and asserts it resolves
to the SAME identity the spine (board_catalog) and the simulator declare. It
locks the classifier's behavior (a regression on any SKU fails here) and proves
the whole discovery→identification→verification lifecycle runs offline.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.board_catalog import (
    BOARD_FAMILY_ALIASES,
    is_known_board_family,
    known_board_targets,
    lookup_board,
)
from dcent_toolbox.core.preflight import (
    detect_board_family,
    detect_board_target,
    parse_miner_state,
)
from dcent_toolbox.simulators import build_default_profiles

# The classifier is the SSH-gather path — only devices that speak SSH reach it
# (Bitaxe/ESP are HTTP-only and are classified by the detector, not preflight).
_SSH_PROFILES = [p for p in build_default_profiles() if p.speaks_ssh]


def _state(profile):
    return parse_miner_state(profile.gather_stdout())


@pytest.mark.parametrize("profile", _SSH_PROFILES, ids=lambda p: p.board_target)
def test_classified_family_matches_profile_and_spine(profile):
    family = detect_board_family(_state(profile))
    assert family == profile.board_family, (
        f"{profile.board_target}: classified family {family!r} != "
        f"profile/spine {profile.board_family!r}"
    )
    assert is_known_board_family(family)


@pytest.mark.parametrize("profile", _SSH_PROFILES, ids=lambda p: p.board_target)
def test_classified_target_matches_profile_and_is_known(profile):
    target = detect_board_target(_state(profile))
    assert target == profile.board_target, (
        f"{profile.board_target}: classified target {target!r} != declared "
        f"{profile.board_target!r}"
    )
    assert target in known_board_targets()


@pytest.mark.parametrize("profile", _SSH_PROFILES, ids=lambda p: p.board_target)
def test_classified_target_and_family_are_mutually_consistent(profile):
    state = _state(profile)
    family = detect_board_family(state)
    target = detect_board_target(state)
    # The classified target's catalog family must equal the classified family
    # (resolving the spine's family aliases) — the two heuristics can't disagree.
    descriptor = lookup_board(target)
    assert descriptor is not None
    catalog_family = BOARD_FAMILY_ALIASES.get(
        descriptor.board_family, descriptor.board_family
    )
    resolved_family = BOARD_FAMILY_ALIASES.get(family, family)
    assert catalog_family == resolved_family, (
        f"{target}: catalog family {catalog_family!r} != classified {resolved_family!r}"
    )


def test_full_supported_antminer_fleet_is_covered():
    # Every supported Antminer SKU reaches the classifier over SSH.
    covered = {p.board_target for p in _SSH_PROFILES}
    required = {
        "am1-s9", "am1-s15", "am2-s17", "am2-s19", "am2-s19pro",
        "am2-s19jpro-zynq", "amlogic-s21", "amlogic-s21pro", "amlogic-s21xp",
    }
    assert required <= covered, f"not exercised by the classifier: {required - covered}"


# ── critical disambiguation ordering (the preflight comments' invariants) ───
def test_s19j_pro_zynq_not_swallowed_by_plain_s19():
    # `s19j` must be matched before `s19` so the S19j Pro Zynq target wins.
    from dcent_toolbox.simulators import default_profile

    s19j = default_profile("am2-s19jpro-zynq")
    assert detect_board_target(_state(s19j)) == "am2-s19jpro-zynq"


def test_plain_s19_does_not_classify_as_s19j():
    from dcent_toolbox.simulators import default_profile

    s19 = default_profile("am2-s19")
    tgt = detect_board_target(_state(s19))
    assert tgt == "am2-s19"
    assert "s19j" not in tgt


def test_s15_not_swallowed_by_s19_s21_tokens():
    from dcent_toolbox.simulators import default_profile

    s15 = default_profile("am1-s15")
    assert detect_board_target(_state(s15)) == "am1-s15"


def test_vr05_s19j_pro_a_resolves_to_its_own_target_not_amlogic_s19j():
    # VR-05 (round-5, 2026-11-05): the held VNish jpro-a fw-info strings must
    # classify to am3-s19jproa — never the broad amlogic-s19j branch (the
    # prior silent misclassification).
    from dcent_toolbox.core.preflight import MinerState

    for model, hwid in (
        ("Antminer S19j Pro A", "amlctrl_bhb42603"),
        ("s19jpro-a", ""),
        ("", "s19jproa"),
    ):
        state = MinerState(
            arch="aarch64",
            model=model,
            hwid=hwid,
            soc="Amlogic AXG (A113D)",
        )
        assert detect_board_target(state) == "am3-s19jproa", (model, hwid)
    # The plain S19j Pro on the same carrier still classifies to its own row.
    plain = MinerState(
        arch="aarch64", model="Antminer S19j Pro", hwid="amlctrl_bhb42601",
        soc="Amlogic AXG (A113D)",
    )
    assert detect_board_target(plain) in {"amlogic-s19j", "am3-s19jpro-aml"}
