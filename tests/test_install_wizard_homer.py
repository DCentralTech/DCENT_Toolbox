# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Homer-friendly plain-language additions to the TUI install wizard.

Locks the plain-language identity + recommended-method line on the Target step
and the "you are mining" terminal success state on the Verify step. These read
``core.install_methods`` / ``core.install_ux`` so the interactive install flow
speaks the same honest, plain language as ``dcent install --simple``.
"""

from __future__ import annotations

from dcent_toolbox.tui.install.wizard_steps.target import TargetStep
from dcent_toolbox.tui.install.wizard_steps.verify import VerifyStep
from dcent_toolbox.tui.tools import ToolResult


# ── Target step: plain-language identity + recommended method ────────────────
def test_target_leads_with_plain_language_for_supported_board():
    state = {
        "targets": ["10.0.0.1"],
        "contexts": {"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9",
                                  "asic": "bm1387"}},
    }
    body = TargetStep.render(state)
    assert "Antminer S9" in body
    assert "best way to install" in body
    assert "Recommended" in body
    # Technical fingerprint is preserved (below, for power users).
    assert "am1-s9" in body
    assert "bm1387" in body


def test_target_experimental_board_not_labelled_recommended():
    state = {
        "targets": ["10.0.0.2"],
        "contexts": {"10.0.0.2": {"family": "am2-s19jpro-zynq"}},
    }
    body = TargetStep.render(state)
    assert "Antminer S19j Pro" in body
    # Experimental must not read as Recommended.
    assert "Experimental" in body
    assert "(Recommended)" not in body


def test_target_unmapped_board_says_not_supported():
    state = {
        "targets": ["10.0.0.3"],
        "contexts": {"10.0.0.3": {"family": "future-s23"}},
    }
    body = TargetStep.render(state)
    assert "not supported yet" in body.lower()


def test_target_no_family_does_not_crash():
    state = {"targets": ["10.0.0.4"], "contexts": {"10.0.0.4": {}}}
    body = TargetStep.render(state)
    assert "10.0.0.4" in body


# ── Verify step: "you are mining" terminal success ───────────────────────────
def _proven_state():
    return {
        "verify_running": False,
        "verify_result": ToolResult(
            ok=True,
            proof_ladder_state="mining_proof_observed",
            proof_scope="target_observed",
            summary="ok",
            rows=[{"ip": "10.0.0.1", "status": "proven", "board_family": "am1-s9"}],
            targets=["10.0.0.1"],
        ),
        "targets": ["10.0.0.1"],
        "contexts": {"10.0.0.1": {"family": "am1-s9"}},
        "verify_rows": [{"ip": "10.0.0.1", "status": "proven"}],
    }


def test_verify_proven_shows_you_are_mining():
    body = VerifyStep.render(_proven_state())
    assert "you are mining" in body.lower()
    assert "Antminer S9" in body


def test_verify_partial_does_not_show_you_are_mining():
    state = _proven_state()
    state["verify_result"] = ToolResult(
        ok=True,
        proof_ladder_state="expected_version_observed",
        proof_scope="target_observed_partial",
        summary="ok",
        rows=[{"ip": "10.0.0.1", "status": "partial", "board_family": "am1-s9"}],
        targets=["10.0.0.1"],
    )
    body = VerifyStep.render(state)
    assert "you are mining" not in body.lower()
