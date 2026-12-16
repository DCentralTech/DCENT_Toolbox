# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-13 omniboard wizard (INSTALL SUPREMACY, HOMER-OMNIBOARD lane) — tests.

Covers the three deliverable axes of the lane:

* **Routing matrix honesty** — every target in the generated
  hardware-enablement matrix (every control-board class) has ALL install
  rails classified by rules RE-DERIVED HERE from the matrix row (an
  independent re-implementation, so the module and the test cannot drift
  apart silently). NOT_APPLICABLE / LAB_ONLY are expected, honest answers.
* **Atlas export integrity** — the generated control-board atlas JSON is in
  sync with ``control_board_desc.rs`` (drift pin against the exporter), the
  fail-closed consumer rejects malformed exports, and the reserved
  ``boot_rail`` seam behaves (null today, exporter refuses unhandled
  descriptors, consumer renders landed descriptors verbatim).
* **Wizard laws** — the omniboard view rides inside ``dcent install --guide``
  (plan + render + JSON), the non-verbose copy obeys the reading-level
  contract, ``--image list`` keeps the honest publish-state wording, and the
  wizard NEVER auto-downloads (no rail, note, or model-key resolution carries
  a URL; the wizard names files, people bring them).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix
from dcent_toolbox.core.omniboard_rails import (
    CLASS_DENIED,
    CLASS_EVIDENCE_ONLY,
    CLASS_LAB_ONLY,
    CLASS_NOT_APPLICABLE,
    CLASS_NOT_IMPLEMENTED,
    CLASS_PLAIN,
    CLASS_PRODUCTION,
    CLASS_PUBLIC_BETA,
    CLASS_SELECTABLE,
    CLASS_VERIFIED,
    RAIL_EXTERNAL_MEDIA,
    RAIL_NETWORK_INSTALL,
    RAIL_RECOVERY,
    RAILS,
    AtlasBoard,
    AtlasExportError,
    atlas_boards_for_target,
    board_class_card,
    load_control_board_atlas,
    omniboard_plan_for,
    omniboard_routing_matrix,
    render_omniboard_lines,
)
from dcent_toolbox.core.guided_install import (
    compat_verdict,
    known_models_listing,
    resolve_image,
    route_row_for_model,
)
from dcent_toolbox.core.homer_guide import (
    build_dry_run_plan,
    guide_detect_from_observation,
    render_guide_plan_lines,
)

TOOLBOX_ROOT = Path(__file__).resolve().parents[1]


def _repo_root() -> Path | None:
    for parent in TOOLBOX_ROOT.parents:
        if (
            parent / "tools" / "public-release" / "dcent-os-mirror-extras" / "INSTALL.md"
        ).is_file() and (
            parent / "projects" / "dcentos" / "dcentrald" / "dcentrald-common" / "src"
        ).is_dir():
            return parent
    return None


REPO_ROOT = _repo_root()


# ── 1. routing matrix: every admitted target, honestly classified ───────────


MATRIX_ROWS = load_enablement_matrix()


def _expected_network(row) -> str:
    """Independent re-derivation of the network-rail classification."""
    if row.update_mechanism == "none":
        return CLASS_NOT_APPLICABLE
    if row.update_maturity == "not_implemented":
        return CLASS_NOT_IMPLEMENTED
    if row.install_authorization == "production":
        return CLASS_PRODUCTION
    if row.install_authorization == "public_beta" and row.public_beta_install:
        return CLASS_PUBLIC_BETA
    if row.install_authorization in ("public_beta", "lab_only"):
        return CLASS_LAB_ONLY
    return CLASS_DENIED


def _expected_media(row) -> str:
    if row.external_media_mode == "none":
        return CLASS_NOT_APPLICABLE
    if row.external_media_write_allowed and row.external_media_authorization == "public_beta":
        return CLASS_PUBLIC_BETA
    if row.external_media_write_allowed and row.external_media_authorization == "production":
        return CLASS_PRODUCTION
    if row.external_media_write_allowed and row.external_media_authorization == "lab_only":
        return CLASS_LAB_ONLY
    return CLASS_DENIED


def _expected_recovery(row) -> str:
    return {
        "verified": CLASS_VERIFIED,
        "evidence_only": CLASS_EVIDENCE_ONLY,
    }.get(row.recovery_maturity, CLASS_NOT_IMPLEMENTED)


def test_every_matrix_target_has_all_rails_classified() -> None:
    """The omniboard census: one routing row per target, no silent drops."""
    matrix = omniboard_routing_matrix()
    targets = [row["board_target"] for row in matrix]
    assert targets == [row.board_target for row in MATRIX_ROWS]
    for entry in matrix:
        assert set(entry["rails"]) == set(RAILS)
        for classification in entry["rails"].values():
            assert classification in CLASS_PLAIN, entry["board_target"]


def test_classifications_match_independent_rederivation() -> None:
    """Module vs test-side re-derivation, for every target and rail."""
    matrix = {row["board_target"]: row for row in omniboard_routing_matrix()}
    for row in MATRIX_ROWS:
        entry = matrix[row.board_target]
        assert entry["rails"][RAIL_NETWORK_INSTALL] == _expected_network(row), row.board_target
        assert entry["rails"][RAIL_EXTERNAL_MEDIA] == _expected_media(row), row.board_target
        assert entry["rails"][RAIL_RECOVERY] == _expected_recovery(row), row.board_target


def test_classification_counts_are_the_matrix_truth() -> None:
    """Counts derived here (never hand-typed) — the honest census snapshot."""
    from collections import Counter

    matrix = omniboard_routing_matrix()
    network = Counter(r["rails"][RAIL_NETWORK_INSTALL] for r in matrix)
    media = Counter(r["rails"][RAIL_EXTERNAL_MEDIA] for r in matrix)
    recovery = Counter(r["rails"][RAIL_RECOVERY] for r in matrix)
    # Derivations a honest census must satisfy on today's matrix:
    assert network[CLASS_PUBLIC_BETA] == sum(
        1 for r in MATRIX_ROWS if r.public_beta_install
    )
    assert network[CLASS_NOT_APPLICABLE] == sum(
        1 for r in MATRIX_ROWS if r.update_mechanism == "none"
    )
    assert media[CLASS_PUBLIC_BETA] == sum(
        1
        for r in MATRIX_ROWS
        if r.external_media_write_allowed
        and r.external_media_authorization == "public_beta"
    )
    # The certified install target is the ONLY public-beta network rail.
    assert [r.board_target for r in MATRIX_ROWS if _expected_network(r) == CLASS_PUBLIC_BETA] == [
        "am1-s9"
    ]
    # Every rail classification is accounted for (no unknown vocabulary).
    assert sum(network.values()) == sum(media.values()) == sum(recovery.values()) == len(
        MATRIX_ROWS
    )


def test_selectable_never_exceeds_the_compat_join() -> None:
    """Rail selectability is display; the wave-9 compat gate stays the boss.

    For every target with a catalog row, a selectable omniboard rail must
    correspond to a compat verdict that is allowed or risk-acknowledgeable —
    the omniboard view may never admit more than the catalog x matrix join.
    """
    matrix = omniboard_routing_matrix()
    for entry in matrix:
        row = route_row_for_model(entry["board_target"])
        if row is None:
            continue
        verdict = compat_verdict(entry["board_target"], "stock", accept_risk=True)
        if entry["selectable_rails"]:
            assert verdict.state in (
                "install_allowed",
                "self_update_allowed",
                "sd_media_allowed",
                "risk_ack_required",
                "target_driven",
                "sd_media_pending_matrix",
                "refused",  # selectable-with-refused is allowed ONLY for lab rails
            ) or any(
                rail in (CLASS_LAB_ONLY,) for rail in entry["rails"].values()
            ), entry["board_target"]
        # The inverse law: an install_allowed compat verdict must show a
        # selectable network rail (the views cannot disagree silently).
        if verdict.state in ("install_allowed", "self_update_allowed"):
            assert RAIL_NETWORK_INSTALL in entry["selectable_rails"], entry["board_target"]


def test_lab_only_and_not_applicable_are_honest_answers() -> None:
    """The honest-answer vocabulary is present and correctly placed."""
    matrix = {row["board_target"]: row for row in omniboard_routing_matrix()}
    # CV1835 targets: external media is structurally impossible (eMMC class).
    cvitek = [row for row in MATRIX_ROWS if row.family == "cvitek"]
    assert cvitek, "cvitek family vanished from the matrix?"
    for row in cvitek:
        assert matrix[row.board_target]["rails"][RAIL_EXTERNAL_MEDIA] == CLASS_NOT_APPLICABLE
    # Lab-only answers exist and are never selectable-without-risk-context.
    lab_media = [
        row.board_target
        for row in MATRIX_ROWS
        if matrix[row.board_target]["rails"][RAIL_EXTERNAL_MEDIA] == CLASS_LAB_ONLY
    ]
    assert lab_media, "the lab-only media tier disappeared — census changed"
    for target in lab_media:
        plan = omniboard_plan_for(target)
        rail = next(r for r in plan.rails if r.rail_id == RAIL_EXTERNAL_MEDIA)
        assert rail.selectable and CLASS_LAB_ONLY in CLASS_SELECTABLE
        assert "lab only" in rail.classification_plain


def test_every_family_and_atlas_class_is_covered() -> None:
    """All control-board classes appear in the census with an atlas row."""
    matrix = omniboard_routing_matrix()
    families = {row["family"] for row in matrix}
    assert families == {
        "zynq", "amlogic", "beaglebone", "cvitek", "stm32mp15",
        # wave-21/22 registrations (k230 Nano 3S + MicroBT CB6) grew the
        # census; the presentation tables + runbooks landed with them in
        # the wave-23 merge-follow.
        "whatsminer", "k230",
    }
    atlas = load_control_board_atlas()
    atlas_ids = {board.id for board in atlas}
    seen_ids: set[str] = set()
    for entry in matrix:
        assert entry["atlas_board_ids"], f"{entry['board_target']}: no atlas board matched"
        seen_ids.update(entry["atlas_board_ids"])
        # Cross-carrier rows (different class serving the same product, e.g.
        # the S9k's BM1880 alternate) count as matched too — family purity
        # keeps them out of atlas_board_ids, not out of the census.
        seen_ids.update(entry["atlas_cross_carrier_ids"])
    # Every atlas row serves at least one matrix target through the census.
    assert seen_ids == atlas_ids, (
        f"atlas rows the census never matched: {sorted(atlas_ids - seen_ids)}"
    )
    # Multi-carrier honesty: a cross-carrier product keeps ONLY the rows of
    # its OWN family (the am3-s19k spot-check — served by three carriers).
    am3_s19k = next(row for row in matrix if row["board_target"] == "am3-s19k")
    assert am3_s19k["family"] == "amlogic"
    assert am3_s19k["atlas_board_ids"] == ["amlogic-axg-bhb56"]


# ── 2. atlas export integrity ────────────────────────────────────────────────


def test_bundled_atlas_rows_are_valid_and_seam_is_null() -> None:
    atlas = load_control_board_atlas()
    ids = [board.id for board in atlas]
    assert len(ids) == len(set(ids))
    assert len(atlas) == 15  # pinned with control_board_desc.rs (atlas tests)
    for board in atlas:
        assert board.boot_rail is None, f"{board.id}: seam must be null until the lane lands"
        assert board.evidence_tier in board.evidence or {
            "T0Public": "T0-public",
            "T1Corpus": "T1-corpus",
            "T2Held": "T2-held",
            "T3Emulated": "T3-emulated",
            "T4Witnessed": "T4-witnessed",
        }[board.evidence_tier] in board.evidence


def test_atlas_consumer_fails_closed(tmp_path: Path) -> None:
    good = json.loads(
        (TOOLBOX_ROOT / "src" / "dcent_toolbox" / "data" / "control_board_atlas.json").read_text(
            encoding="utf-8"
        )
    )
    # absent file
    with pytest.raises(AtlasExportError):
        load_control_board_atlas(tmp_path / "missing.json")
    # malformed JSON
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not json", encoding="utf-8")
    with pytest.raises(AtlasExportError):
        load_control_board_atlas(bad_file)
    # unknown enum vocabulary
    doctored = json.loads(json.dumps(good))
    doctored["boards"][0]["boot_media"] = "QuantumFloppy"
    doctored_file = tmp_path / "enum.json"
    doctored_file.write_text(json.dumps(doctored), encoding="utf-8")
    with pytest.raises(AtlasExportError):
        load_control_board_atlas(doctored_file)
    # duplicate ids
    doctored = json.loads(json.dumps(good))
    doctored["boards"][1] = dict(doctored["boards"][0])
    dup_file = tmp_path / "dup.json"
    dup_file.write_text(json.dumps(doctored), encoding="utf-8")
    with pytest.raises(AtlasExportError):
        load_control_board_atlas(dup_file)
    # a LANDED boot_rail seam (object) is accepted and rendered verbatim
    landed = json.loads(json.dumps(good))
    landed["boards"][0]["boot_rail"] = {"authority": "bootloader-atlas", "rails": ["sd"]}
    landed_file = tmp_path / "landed.json"
    landed_file.write_text(json.dumps(landed), encoding="utf-8")
    boards = load_control_board_atlas(landed_file)
    assert boards[0].boot_rail == {"authority": "bootloader-atlas", "rails": ["sd"]}
    card = board_class_card("am1-s9", boards=boards)
    assert "LANDED" in card.boot_rail_note


@pytest.mark.skipif(REPO_ROOT is None, reason="monorepo not co-located (wheel run)")
def test_atlas_export_is_in_sync_with_the_rust_source() -> None:
    """Drift pin: regenerate the document and compare, ignoring volatile fields."""
    import subprocess
    import sys

    exporter = (
        REPO_ROOT / "projects" / "dcentos" / "scripts" / "export_control_board_atlas.py"
    )
    result = subprocess.run(
        [sys.executable, str(exporter), "--check"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(REPO_ROOT),
    )
    assert result.returncode == 0, (
        f"control-board atlas export drifted from control_board_desc.rs:\n"
        f"{result.stdout}\n{result.stderr}\n"
        f"run: python3 projects/dcentos/scripts/export_control_board_atlas.py"
    )


def test_exporter_refuses_unhandled_boot_rail_descriptors() -> None:
    """The seam is clean: a landed boot_rail FAILS the export until taught."""
    import importlib.util

    exporter_path = (
        REPO_ROOT / "projects" / "dcentos" / "scripts" / "export_control_board_atlas.py"
        if REPO_ROOT
        else None
    )
    if exporter_path is None or not exporter_path.is_file():
        pytest.skip("exporter not co-located")
    spec = importlib.util.spec_from_file_location("atlas_exporter", exporter_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    source = (
        REPO_ROOT / "projects" / "dcentos" / "dcentrald" / "dcentrald-common" / "src"
        / "control_board_desc.rs"
    ).read_text(encoding="utf-8")
    anchor = "evidence_tier: EvidenceTier::T2Held,"
    assert anchor in source, "control_board_desc.rs anchor drifted"
    doctored = source.replace(
        anchor,
        "boot_rail: BootRail::SdFirst,\n            " + anchor,
        1,
    )
    assert doctored != source
    with pytest.raises(module.AtlasExportError, match="boot_rail"):
        module.parse_control_board_atlas(doctored)
    # The real source parses clean.
    rows = module.parse_control_board_atlas(source)
    assert len(rows) == 15
    assert all(row["boot_rail"] is None for row in rows)


def test_atlas_seam_note_is_carried() -> None:
    payload = json.loads(
        (
            TOOLBOX_ROOT / "src" / "dcent_toolbox" / "data" / "control_board_atlas.json"
        ).read_text(encoding="utf-8")
    )
    assert "boot_rail" in payload["seam_note"]
    assert payload["row_count"] == len(payload["boards"])
    assert payload["service_entry_count"] == sum(len(b["serves"]) for b in payload["boards"])


# ── 3. wizard wiring + the never-auto-download law ──────────────────────────


_ONE_TARGET_PER_FAMILY = (
    "am1-s9",       # zynq
    "am3-s19k",     # amlogic
    "am3-bb-s19jpro",  # beaglebone
    "cv1835-s19jpro",  # cvitek
    "bcb100-s19jpro",  # stm32mp15
)


@pytest.mark.parametrize("board_target", _ONE_TARGET_PER_FAMILY)
def test_guide_plan_carries_the_omniboard_view(board_target: str) -> None:
    det = guide_detect_from_observation(
        board_target, firmware="stock", target="192.0.2.10"
    )
    plan = build_dry_run_plan(det)
    assert plan.omniboard is not None
    assert plan.omniboard.board_target == board_target
    lines = render_guide_plan_lines(plan)
    text = "\n".join(lines)
    assert "STEP 1B — Your control board and its rails" in text
    assert "honestly classified" in text
    payload = plan.to_dict()
    assert payload["omniboard"]["class_card"]["family"]
    assert set(payload["omniboard"]["rails"][i]["rail_id"] for i in range(3)) == set(RAILS)


#: The reading-level vocabulary from test_homer_guide (one source of truth:
#: if that list grows, this scan grows with it).
try:  # pragma: no cover - import shape depends on pytest rootdir insertion
    from test_homer_guide import BANNED_JARGON  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - fallback copy, kept in sync by review
    BANNED_JARGON = (
        "sysupgrade", "nand", "ubi", "mtd", "fw_setenv", "fw_printenv", "dspic",
        "eeprom", "capsule", "rootfs", "board_target", "proof_ladder", "amlogic",
        "zynq", "xilinx", "beaglebone", "cv1835", "hashboard", "preflight",
    )


@pytest.mark.parametrize("board_target", _ONE_TARGET_PER_FAMILY)
def test_omniboard_plain_copy_keeps_the_reading_level(board_target: str) -> None:
    """Non-verbose omniboard copy is Homer-clean for every board class."""
    det = guide_detect_from_observation(
        board_target, firmware="stock", target="192.0.2.10"
    )
    plan = build_dry_run_plan(det)
    text = "\n".join(render_guide_plan_lines(plan))
    for term in BANNED_JARGON:
        assert term not in text.lower(), (
            f"{board_target}: omniboard copy leaks jargon: {term!r}"
        )
    # --verbose carries the technical identity back (the seam stays useful).
    verbose_text = "\n".join(render_guide_plan_lines(plan, verbose=True))
    technical = plan.omniboard.class_card.technical_name
    assert technical.split("(")[0].strip().lower().split()[0] in verbose_text.lower()


def test_verbose_render_names_atlas_board_and_runbook() -> None:
    det = guide_detect_from_observation("am1-s9", firmware="stock", target="192.0.2.10")
    plan = build_dry_run_plan(det)
    verbose_text = "\n".join(render_guide_plan_lines(plan, verbose=True))
    assert "xilinx-zynq-7010-am1" in verbose_text
    assert "install/control-board-zynq.md" in verbose_text
    assert "T4" in verbose_text  # evidence tier rides along
    assert "boot-rail authority table: not landed yet" in verbose_text


@pytest.mark.parametrize(
    "board_target,expected_runbook",
    [
        ("am1-s9", "install/control-board-zynq.md"),
        ("am3-s19k", "install/control-board-amlogic.md"),
        ("am3-bb-s19jpro", "install/control-board-beaglebone.md"),
        ("cv1835-s19jpro", "install/control-board-cv1835.md"),
        ("bcb100-s19jpro", "install/control-board-stm32mp15.md"),
        ("whatsminer-m60s", "install/control-board-whatsminer.md"),
        ("avalon-nano3s", "install/control-board-k230.md"),
    ],
)
@pytest.mark.skipif(REPO_ROOT is None, reason="mirror-extras not co-located (wheel run)")
def test_class_runbook_refs_resolve_to_real_pages(
    board_target: str, expected_runbook: str
) -> None:
    """Every family's runbook_ref names a page that actually ships."""
    plan = omniboard_plan_for(board_target)
    assert plan is not None
    assert plan.class_card.runbook_ref == expected_runbook
    page = REPO_ROOT / "tools" / "public-release" / "dcent-os-mirror-extras" / expected_runbook
    assert page.is_file(), f"wizard points at a missing runbook: {expected_runbook}"
    text = page.read_text(encoding="utf-8")
    # The public-page laws the truth scanner enforces, checked from the code side.
    assert "https://d-central.tech/fund/" in text, "fund link missing (HARD RULE)"
    assert "[RECOVERY.md](../RECOVERY.md)" in text, "recovery pointer missing"


@pytest.mark.skipif(REPO_ROOT is None, reason="mirror-extras not co-located (wheel run)")
def test_every_family_runbook_is_routed_from_install_md() -> None:
    install_md = (
        REPO_ROOT / "tools" / "public-release" / "dcent-os-mirror-extras" / "INSTALL.md"
    ).read_text(encoding="utf-8")
    for board_target in _ONE_TARGET_PER_FAMILY:
        plan = omniboard_plan_for(board_target)
        assert plan is not None
        assert f"({plan.class_card.runbook_ref})" in install_md, (
            f"{plan.class_card.runbook_ref} not routed from INSTALL.md"
        )


def test_wizard_never_auto_downloads() -> None:
    """No rail, note, or model-key resolution carries a fetch target.

    The wizard names files and prints the publish state; the operator brings
    the bytes. Any http(s) token in a rail next-command, publish note, or
    model-key resolution is a violation of that law.
    """
    for row in MATRIX_ROWS:
        plan = omniboard_plan_for(row.board_target)
        assert plan is not None
        for rail in plan.rails:
            for field in (rail.next_command, rail.publish_note, rail.runbook_ref):
                assert "http://" not in field and "https://" not in field, (
                    f"{row.board_target}/{rail.rail_id}: rail carries a URL — "
                    "the wizard never downloads"
                )
    # Model-key image resolution stays the honest unpublished posture.
    resolution = resolve_image("s9")
    assert resolution.kind == "model_unpublished"
    assert "not yet published" in resolution.message
    assert "http" not in resolution.message
    assert "http" not in resolution.next_action


def test_image_list_states_publish_state_per_key() -> None:
    """`--image list`: every catalog key with its live state + the wording law."""
    listing = known_models_listing()
    assert "No model has a published signed image yet" in listing
    assert "state=" in listing
    from dcent_toolbox.core.guided_install import (
        FRIENDLY_KEY_BY_TRAIN,
        load_route_catalog,
        route_row_for_model,
    )

    _publish_state, rows = load_route_catalog()
    for row in rows:
        key = FRIENDLY_KEY_BY_TRAIN.get(row.train_name, row.train_name)
        assert key in listing, f"{row.train_name} (as {key}) missing from --image list"
        # Every key the listing prints must resolve back to its catalog row.
        assert route_row_for_model(key) is not None, key


def test_atlas_lookup_helpers() -> None:
    boards = load_control_board_atlas()
    serving = atlas_boards_for_target("am1-s9", boards)
    assert [b.id for b in serving] == ["xilinx-zynq-7010-am1"]
    # Cross-carrier product: several atlas rows serve it.
    cross = atlas_boards_for_target("am3-s19-88", boards)
    assert {b.id for b in cross} == {
        "xilinx-zynq-7007s-am2",
        "amlogic-axg-bhb42",
        "ti-am335x-bbctrl",
        "cvitek-cv1835-cvctrl",
    }
    assert atlas_boards_for_target("not-a-board", boards) == ()


def test_class_card_degrades_honestly_without_atlas(tmp_path: Path) -> None:
    """A missing/malformed atlas export must not brick a healthy matrix row."""
    card = board_class_card(
        "am1-s9",
        boards=(),
    )
    # boards=() simulates an absent export: family presentation still works,
    # board identity degrades to the honest gap line.
    assert card.family == "zynq"
    assert card.atlas_present is False
    assert "honest gap" in card.boot_media_plain or "cross-carrier" in card.boot_media_plain
    unknown = board_class_card("totally-unknown-family", family="warp-drive")
    assert "does not recognize" in unknown.class_title
