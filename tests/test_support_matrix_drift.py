# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Doc/registry drift gate for the platform support-readiness claims.

The install-readiness story is told in two places that can silently diverge:

  * the machine-readable installer registry
    (:func:`dcent_toolbox.core.installer.iter_install_support_facts`), which is
    the source of truth for what routes actually ship and how far their proof
    reaches (``planner_outcome`` / ``proof_scope``); and
  * the human docs (dcentos/README.md support table,
    ``docs/PLATFORMS.md``, ``docs/COMPETITIVE_FEATURE_MATRIX.md``).

Before this gate, the two drifted: a dev-tree PLATFORMS walk-back that demoted
S19 Pro from "mining proven" to "experimental bring-up" never reached the
public mirror, which kept shipping the stronger claim. These tests bind the
docs to the registry so a readiness column can't quietly outrun the code
again.

The tests are monorepo-scoped: they skip cleanly when the docs aren't
co-located (wheel / standalone export), since there is nothing to cross-check
there.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from dcent_toolbox.core.installer import iter_install_support_facts

# ── Ground truth pinned from product decisions (see root the project docs) ──────────

# The two board targets the project claims as the public-beta-supported tier.
# Memory rule: "Beta-supported tier = am1-s9 + am2-s19jpro-zynq (XIL) only."
BETA_SUPPORTED_BOARD_TARGETS = {"am1-s9", "am2-s19jpro-zynq"}

# proof_scope values the registry is currently allowed to expose. NONE of these
# means "public/GA/production install ready" — the strongest is a witnessed,
# exact-target lab route. If a new proof_scope appears here that implies public
# readiness, this allowlist forces an explicit doc + gate reconciliation rather
# than a silent promotion.
STOCK95_ATTESTED_PROOF_SCOPE = "signed_stock95_capsule_device_attestation_required"
ALLOWED_PROOF_SCOPES = {
    "desk_evidence_only",
    "exact_target",
    "exact_target_lab_only",
    # Host-side bytes/analysis only. This is strictly below a device, boot,
    # install, or public-readiness claim (for example quarantined XIL splice
    # research artifacts).
    "local_artifact_only",
    "passthrough_only",
    "physical_media_required",
    "public_beta_7mtd_nvdata_ubifs",
    "upload_only_boot_pending",
    STOCK95_ATTESTED_PROOF_SCOPE,
}

# planner_outcome values that mean "a shipped, test-backed install lane exists".
SUPPORTED_OUTCOMES = {"supported", "ota-supported"}

# Tokens that, if present in a *public install readiness* cell, would assert a
# platform is generally installable. The project's honest position today is
# that NO Antminer has crossed the witnessed-capstone bar, so none of these may
# appear in that column.
GA_PROMOTION_TOKENS = (
    "production ready",
    "production-ready",
    "generally available",
    "ga release",
    "publicly installable",
    "install now",
    "one-click install",
    "no gating",
)

# A readiness cell must carry at least one of these gating markers — this is the
# structural encoding of "not yet a public install route".
GATE_MARKERS = (
    "gated",
    "evidence gap",
    "evidence-gap",
    "pending",
    "required",
    "blocked",
    "lab-only",
    "lab only",
    "not public",
    "not started",
    "lacks a callable hardware runtime",
)


def _find_repo_root() -> Path | None:
    """Walk up from this test until the monorepo doc anchor is found."""
    for parent in Path(__file__).resolve().parents:
        if (parent / "projects" / "dcentos" / "README.md").is_file():
            return parent
    return None


REPO_ROOT = _find_repo_root()

pytestmark = pytest.mark.skipif(
    REPO_ROOT is None,
    reason="monorepo docs not co-located (wheel/standalone export) — nothing to cross-check",
)


def _readiness_rows(readme: str) -> list[tuple[str, str]]:
    """Return (family, readiness-cell) for every Antminer support-table row.

    The table is: | Family | Hardware | ASIC | Mining/driver evidence | Public
    install readiness |. We key on the leading "Industrial Antminer" family
    cell and take the LAST pipe cell as the readiness column.
    """
    rows: list[tuple[str, str]] = []
    for line in readme.splitlines():
        if "Industrial Antminer" not in line or "|" not in line:
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5:
            continue
        rows.append((cells[1], cells[-1]))
    return rows


# ── Registry-side invariants (source of truth) ──────────────────────────────


def test_registry_exposes_no_public_ga_proof_scope():
    """No shipped install route may claim public/GA readiness.

    The documented readiness ceiling rests on this check. A new proof scope
    needs review against the actual route prerequisites and support table.
    """
    facts = iter_install_support_facts()
    seen = {fact.proof_scope for fact in facts}
    unexpected = seen - ALLOWED_PROOF_SCOPES
    assert not unexpected, (
        f"Install registry exposes unrecognized proof scopes {sorted(unexpected)}. "
        "Review the route prerequisites and support table before updating this allowlist."
    )
    stock95 = tuple(fact for fact in facts if fact.proof_scope == STOCK95_ATTESTED_PROOF_SCOPE)
    assert len(stock95) == 1
    route = stock95[0]
    assert (route.route_id, route.source_firmware, route.board_target, route.install_method) == (
        "dcentos-am1-s9-stock95-capsule", "dcentos", "am1-s9", "s9_stock95_sysupgrade",
    )
    assert {"auth-ssh", "root-ssh", "stock95-signed-capsule", "persistent-install"} <= set(route.required_capabilities)


def test_beta_supported_targets_have_a_supported_install_lane():
    """The claimed beta tier must be backed by a real supported install lane.

    Ties the "beta = am1-s9 + am2-s19jpro-zynq only" product claim to the
    registry: if either supported lane is removed, or the tier is widened
    without a backing fact, this fails.
    """
    supported_targets = {
        fact.board_target
        for fact in iter_install_support_facts()
        if fact.planner_outcome in SUPPORTED_OUTCOMES
    }
    missing = BETA_SUPPORTED_BOARD_TARGETS - supported_targets
    assert not missing, (
        f"beta-supported board target(s) {sorted(missing)} have no "
        f"planner_outcome in {sorted(SUPPORTED_OUTCOMES)} install fact backing them"
    )


# ── Doc-side invariants (must not outrun the registry) ──────────────────────


def test_readme_antminer_rows_never_claim_public_install_readiness():
    """Every Antminer readiness cell must be gated and free of GA-promotion.

    This is the drift the gate exists for: a readiness column that quietly says
    "production ready" while the registry still ships only lab-gated routes.
    """
    assert REPO_ROOT is not None
    readme = (REPO_ROOT / "projects" / "dcentos" / "README.md").read_text(encoding="utf-8")
    rows = _readiness_rows(readme)
    assert rows, "could not locate any Industrial Antminer support-table rows in README"

    for family, readiness in rows:
        low = readiness.lower()
        promo = [tok for tok in GA_PROMOTION_TOKENS if tok in low]
        assert not promo, (
            f"README readiness cell for an {family} row claims public/GA "
            f"install readiness ({promo}) while the registry ships only "
            f"lab-gated routes: {readiness!r}"
        )
        assert any(marker in low for marker in GATE_MARKERS), (
            f"README readiness cell for an {family} row lacks any gating marker "
            f"{GATE_MARKERS} — every Antminer route is still gated: {readiness!r}"
        )


def test_supported_install_lanes_are_represented_in_readme():
    """A shipped supported install lane must be acknowledged in the docs.

    Direction: registry -> docs. If a supported route's model silently vanishes
    from the README support table, operators lose the honest per-model picture.
    """
    assert REPO_ROOT is not None
    readme = (REPO_ROOT / "projects" / "dcentos" / "README.md").read_text(encoding="utf-8")

    # board_target -> one or more model tokens that must appear in the README.
    target_tokens = {
        "am1-s9": ("S9",),
        "am1-s9-stock-nand": ("S9",),
        "am2-s19jpro-zynq": ("S19j Pro",),
        "am2-s19pro": ("S19 Pro",),
        "amlogic-stock": ("Amlogic", "S21"),
        "bitaxe-max": ("Bitaxe Max", "Max"),
        "bitaxe-ultra": ("Bitaxe Ultra", "Ultra"),
        "bitaxe-supra": ("Bitaxe Supra", "Supra"),
        "bitaxe-gamma": ("Bitaxe Gamma", "Gamma"),
        "bitaxe-hex-ultra": ("Hex Ultra",),
        "bitaxe-hex-supra": ("Hex Supra",),
        # wave-19 s17-update +3 (2026-10-17): the sibling BM1397 targets
        # registered the am2-s19pro-mirror lab route (registration only).
        "am2-s17plus": ("S17+",),
        "am2-t17": ("T17",),
        "am2-t17plus": ("T17+",),
        # wave-20 bcb100-verdict +1 (2026-10-17): am2-s17 (S17 / S17 Pro via
        # am2-s17p) joined the same lab-route registration class.
        "am2-s17": ("S17",),
        # Wave 4B / v0.11.0: Amlogic 6-MTD / 7-MTD UBIFS / self-update & full 21-target ESP32
        # Bitaxe/NerdAxe/NerdQAxe family lanes.
        "am3-s19jpro-aml": ("S19j Pro",),
        "am3-s19jproa": ("S19j Pro",),
        "am3-s19jproplus": ("S19j Pro",),
        "am3-s19kpro": ("S19k Pro",),
        "amlogic-s19j": ("S19j Pro",),
        "amlogic-s19jxp": ("S19",),
        "amlogic-s19k": ("S19k Pro",),
        "amlogic-s19xp": ("S19 XP", "S19"),
        "amlogic-s21": ("S21",),
        "amlogic-s21pro": ("S21",),
        "amlogic-s21xp": ("S21",),
        "bitaxe-gamma-duo": ("Bitaxe-class", "Bitaxe Gamma"),
        "bitaxe-gt": ("Bitaxe-class",),
        "bitaxe-gt-touch": ("Bitaxe-class",),
        "bitaxe-touch": ("Bitaxe-class",),
        "nerdaxe": ("NerdAxe", "Bitaxe-class"),
        "nerdaxe-gamma": ("NerdAxe", "Bitaxe-class"),
        "nerdeko": ("NerdAxe", "Bitaxe-class"),
        "nerdhaxe-gamma": ("NerdAxe", "Bitaxe-class"),
        "nerdnos": ("NerdAxe", "Bitaxe-class"),
        "nerdoctaxe-gamma": ("NerdAxe", "Bitaxe-class"),
        "nerdoctaxe-plus": ("NerdAxe", "Bitaxe-class"),
        "nerdqaxe": ("NerdAxe", "Bitaxe-class"),
        "nerdqaxe-plus": ("NerdAxe", "Bitaxe-class"),
        "nerdqaxe-pp": ("NerdAxe", "Bitaxe-class"),
        "nerdqx": ("NerdAxe", "Bitaxe-class"),
    }

    supported_targets = {
        fact.board_target
        for fact in iter_install_support_facts()
        if fact.planner_outcome in SUPPORTED_OUTCOMES
    }

    for target in sorted(supported_targets):
        tokens = target_tokens.get(target)
        assert tokens is not None, (
            f"supported install lane for board_target {target!r} has no README "
            "token mapping in this drift gate — add it (and a README row) so the "
            "supported lane stays documented"
        )
        assert any(tok in readme for tok in tokens), (
            f"supported install lane {target!r} is not represented in the README "
            f"support table (expected one of {tokens})"
        )


def _platforms_status_cells(text: str) -> list[str]:
    """Return the readiness/status cells of the PLATFORMS.md per-model table.

    That table is: | Miner | ASIC | Board | Mining/driver evidence | Public
    install readiness |. We scan the two right-hand cells (evidence + readiness)
    of rows that name an Antminer, and skip the header/separator rows. Scoping to
    table cells (not free prose) avoids false positives on the docs' honest
    anti-overclaim guidance, which deliberately quotes forbidden phrases.
    """
    cells: list[str] = []
    for line in text.splitlines():
        if "Antminer" not in line or "|" not in line:
            continue
        parts = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(parts) < 5:
            continue
        cells.extend(parts[-2:])
    return cells


def test_platforms_per_model_cells_carry_no_ga_promotion():
    """PLATFORMS.md per-model cells must not promote past the registry ceiling."""
    assert REPO_ROOT is not None
    path = REPO_ROOT / "projects" / "dcentos" / "docs" / "PLATFORMS.md"
    if not path.is_file():
        pytest.skip("PLATFORMS.md not present")
    cells = _platforms_status_cells(path.read_text(encoding="utf-8"))
    assert cells, "could not locate any Antminer rows in PLATFORMS.md"
    for cell in cells:
        low = cell.lower()
        promo = [tok for tok in GA_PROMOTION_TOKENS if tok in low]
        assert not promo, (
            f"PLATFORMS.md per-model cell claims public/GA readiness ({promo}) "
            f"while the registry ships only lab-gated routes: {cell!r}"
        )
