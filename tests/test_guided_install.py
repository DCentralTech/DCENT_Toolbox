# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""C2 guided install ('Homer friendly' --image flow) — honesty tests.

Every refusal path, the publish-honesty posture, the fund/donation footer,
catalog x matrix fail-closed joins, and the guide route-table drift pins.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from dcent_toolbox.core.guided_install import (
    BOARD_ALIASES,
    CATALOG_CITATION,
    DONATION_POSTURE,
    FUND_URL,
    MATRIX_CITATION,
    ROUTE_TIER_TEXT,
    build_guided_plan,
    compat_verdict,
    compat_verdict_for_image,
    handle_image_flag,
    inject_route_table,
    load_route_catalog,
    render_route_table_md,
    resolve_image,
    route_row_for_model,
    route_table_markers,
)

TOOLBOX_ROOT = Path(__file__).resolve().parents[1]
GUIDES = TOOLBOX_ROOT / "docs" / "guides"

GUIDE_TRAIN_NAMES = {
    "README.md": (
        "s9",
        "s9i", "s9j", "s9se", "s9k",
        "am2-s19jpro",
        "s17-s17pro",
        "s17plus",
        "t17",
        "t17plus",
        "am3-s19kpro",
        "am2-s19pro",
        "am3-s19xp",
        "am3-s19jxp",
    ),
    "quickstart-s9.md": ("s9",),
    "quickstart-native-am1-sd.md": ("s9i", "s9j", "s9se", "s9k"),
    "quickstart-s19j-pro.md": ("am2-s19jpro",),
    "quickstart-s17-family-sd-trial.md": ("s17-s17pro", "s17plus", "t17", "t17plus"),
    "quickstart-s19k-pro.md": ("am3-s19kpro",),
}


# ── catalog ──────────────────────────────────────────────────────────────────


def test_catalog_loads_and_has_all_train_routes():
    publish_state, rows = load_route_catalog()
    # WP-60 Commit D catalog derived strictly from v0.11.0 CHANNELS.json.
    assert publish_state == "v0_11_0_channels_derived"
    routes = {row.install_route for row in rows}
    assert routes == {
        "first_install_and_self_update",
        "self_update_only",
        "sd_trial_boot_only",
        "operator_staged",
    }


def test_catalog_ring_matches_board_desc_release_channels():
    """The legacy catalog field carries the canonical release-channel names."""
    ring_by_board = {
        "am1-s9": "Beta",
        "am2-s19j": "Beta",
        "am2-s17p": "Beta",
        "am2-s17plus": "Beta",
        "am2-t17": "Beta",
        "am2-t17plus": "Beta",
        "am3-s19k": "Beta",
    }
    _, rows = load_route_catalog()
    by_board = {row.board_target: row.admission_ring for row in rows}
    for board, ring in ring_by_board.items():
        assert by_board.get(board) == ring, f"{board} ring drifted: {by_board.get(board)}"


# ── compat gate: every verdict ──────────────────────────────────────────────


@pytest.mark.parametrize("ring,channel", [("Stable", "stable"), ("Beta", "beta"), ("Unsupported", "unsupported"),
                                          ("Experimental", "experimental"), ("Lab preview", "lab-preview")])
def test_catalog_accepts_only_matching_canonical_release_channels(ring, channel):
    import dcent_toolbox.core.guided_install as gi
    raw = json.loads(gi._catalog_path().read_text(encoding="utf-8"))["routes"][0]
    raw.update(admission_ring=ring, channel=channel)
    assert gi._parse_route_row(raw).admission_ring == ring
    raw["channel"] = "beta" if channel != "beta" else "stable"
    with pytest.raises(gi.RouteCatalogError, match="channel does not match"):
        gi._parse_route_row(raw)


@pytest.mark.parametrize("legacy", ["PublicBeta", "ExperimentalOptIn", "Denied", "Unknown", "beta", ""])
def test_catalog_rejects_obsolete_or_unknown_admission_spellings(legacy):
    import dcent_toolbox.core.guided_install as gi
    raw = json.loads(gi._catalog_path().read_text(encoding="utf-8"))["routes"][0]
    raw["admission_ring"] = legacy
    with pytest.raises(gi.RouteCatalogError, match="unknown admission_ring"):
        gi._parse_route_row(raw)


@pytest.mark.parametrize("route,source", [
    ("first_install_and_self_update", "stock"),
    ("first_install_and_self_update", "dcentos"),
    ("self_update_only", "dcentos"),
    ("sd_trial_boot_only", "stock"),
])
def test_unsupported_channel_never_inherits_install_or_media_authority(monkeypatch, route, source):
    from dataclasses import replace
    import dcent_toolbox.core.guided_install as gi
    row = replace(gi.route_row_for_model("s9"), admission_ring="Unsupported", channel="unsupported", install_route=route, blocked_reason="")
    matrix = replace(gi._matrix_row_for(row)[0], install_authorization="production", public_beta_install=True, persistent_update_allowed=True, external_media_authorization="public_beta", external_media_write_allowed=True)
    monkeypatch.setattr(gi, "route_row_for_model", lambda key: row)
    monkeypatch.setattr(gi, "_matrix_row_for", lambda candidate: (matrix, ""))
    verdict = gi.compat_verdict("s9", source_firmware=source)
    assert verdict.state == "risk_ack_required"
    assert not verdict.allowed and not verdict.to_dict()["risk_acknowledged"]
    assert "Unsupported" in verdict.reasons[0]
    consent = gi.compat_verdict("s9", source_firmware=source, accept_risk=True)
    assert consent.allowed and consent.to_dict()["risk_acknowledged"]
    assert consent.state == ("sd_media_allowed" if route == "sd_trial_boot_only" else
                             "self_update_allowed" if source == "dcentos" else "install_allowed")


@pytest.mark.parametrize("ring", ["Stable", "Beta"])
@pytest.mark.parametrize("route,source,expected", [
    ("first_install_and_self_update", "stock", "install_allowed"),
    ("self_update_only", "dcentos", "self_update_allowed"),
    ("sd_trial_boot_only", "stock", "sd_media_allowed"),
])
def test_publishable_channel_still_requires_the_specific_matrix_capability(monkeypatch, ring, route, source, expected):
    from dataclasses import replace
    import dcent_toolbox.core.guided_install as gi
    row = replace(gi.route_row_for_model("s9"), admission_ring=ring, channel=ring.lower(), install_route=route, blocked_reason="")
    matrix = replace(gi._matrix_row_for(row)[0], install_authorization="public_beta", public_beta_install=True, persistent_update_allowed=True, external_media_authorization="public_beta", external_media_write_allowed=True)
    monkeypatch.setattr(gi, "route_row_for_model", lambda key: row)
    monkeypatch.setattr(gi, "_matrix_row_for", lambda candidate: (matrix, ""))
    assert gi.compat_verdict("s9", source_firmware=source).state == expected
    matrix = replace(matrix, install_authorization="denied", public_beta_install=False, persistent_update_allowed=False, external_media_write_allowed=False)
    assert not gi.compat_verdict("s9", source_firmware=source).allowed


def test_s9_public_beta_first_install_admitted():
    verdict = compat_verdict("s9")
    assert verdict.state == "install_allowed"
    assert verdict.route_row.admission_ring == "Beta"
    assert verdict.matrix_row.public_beta_install is True
    assert ROUTE_TIER_TEXT["first_install_and_self_update"] in verdict.route_tier_text


def test_s19jpro_first_install_refused_with_ring_and_matrix_citation():
    verdict = compat_verdict("s19j-pro")
    assert verdict.state == "refused"
    reason = verdict.reasons[0]
    assert "NOT admitted" in reason
    assert "Beta" in reason
    assert "self_update_only" in reason
    assert CATALOG_CITATION in verdict.citations
    assert MATRIX_CITATION in verdict.citations


def test_s19jpro_self_update_allowed_only_for_dcentos_source():
    assert compat_verdict("s19j-pro", source_firmware="dcentos").state == "self_update_allowed"
    for source in ("", "stock", "braiinsos", "vnish", "luxos"):
        verdict = compat_verdict("s19j-pro", source_firmware=source)
        assert verdict.state == "refused", source
        if source:
            assert "--source dcentos" in verdict.reasons[0]


def test_s17_family_sd_trial_consumes_current_native_media_permission():
    for key in ("s17", "s17-plus", "t17", "t17-plus"):
        verdict = compat_verdict(key)
        assert verdict.state == "sd_media_allowed", key
        assert verdict.matrix_row.external_media_write_allowed
        assert verdict.matrix_row.external_media_authorization == "public_beta"


def test_s19kpro_operator_staged_refused_with_train_blocked_reason(monkeypatch):
    from dataclasses import replace
    import dcent_toolbox.core.guided_install as gi

    # In v0.11.0 am3-s19kpro is promoted to Beta first_install_and_self_update.
    live = compat_verdict("s19k-pro")
    assert live.state == "install_allowed"
    assert live.route_row.install_route == "first_install_and_self_update"

    # A train row carrying a blocked_reason must still refuse verbatim.
    blocked = replace(
        live.route_row,
        install_route="operator_staged",
        blocked_reason="lane held pending ring capstone adjudication",
    )
    monkeypatch.setattr(gi, "route_row_for_model", lambda key: blocked)
    verdict = gi.compat_verdict("s19k-pro")
    assert verdict.state == "refused"
    assert "operator_staged" in verdict.reasons[0]
    assert blocked.blocked_reason in verdict.reasons[0]
    assert "NEVER published" in verdict.route_tier_text


def test_beta_channel_does_not_override_route_or_matrix_capabilities(monkeypatch):
    from dataclasses import replace
    import dcent_toolbox.core.guided_install as gi

    # Promoted v0.11.0 boards with published first-install routes are admitted.
    for key in ("am2-t17e", "s19xp", "s19jxp"):
        live = compat_verdict(key)
        assert live.state == "install_allowed", key
        assert live.route_row.admission_ring == "Beta"
        assert live.route_row.install_route == "first_install_and_self_update"

    # Beta channel must NEVER override missing update/media capabilities:
    # a package-only row (update_mechanism='none', external_media_mode='none')
    # stays a hard capability refusal even under --accept-risk.
    row = replace(gi.route_row_for_model("s19xp"), install_route="operator_staged", blocked_reason="")
    matrix = replace(
        gi._matrix_row_for(row)[0],
        update_mechanism="none",
        external_media_mode="none",
        external_media_write_allowed=False,
        persistent_update_allowed=False,
        install_authorization="denied",
        public_beta_install=False,
    )
    monkeypatch.setattr(gi, "route_row_for_model", lambda key: row)
    monkeypatch.setattr(gi, "_matrix_row_for", lambda candidate: (matrix, ""))
    verdict = gi.compat_verdict("s19xp")
    assert verdict.state == "refused"
    assert "no install mechanism" in verdict.reasons[0]
    assert gi.compat_verdict("s19xp", source_firmware="dcentos").state == "refused"
    assert gi.compat_verdict("s19xp", accept_risk=True).state == "refused"


@pytest.mark.parametrize("key", ["am3-bb-s19jpro"])
def test_operator_staged_without_ack_shows_tier_warning_and_flag(key):
    verdict = compat_verdict(key)
    assert verdict.state == "risk_ack_required"
    warning = verdict.risk_warning
    assert warning is not None and warning.pending
    assert warning.tier == "lab_only"
    assert warning.tier_label == "Lab preview"
    assert "--accept-risk" in verdict.next_action
    payload = verdict.to_dict()
    assert payload["state"] == "risk_ack_required"
    assert payload["allowed"] is False
    assert payload["risk_acknowledged"] is False
    assert payload["risk_warning"]["acknowledgement_required"] is True
    assert payload["risk_warning"]["acknowledge_flag"] == "--accept-risk"


@pytest.mark.parametrize("key", ["am3-bb-s19jpro"])
def test_operator_staged_with_accept_risk_proceeds_to_standard_pipeline(key):
    verdict = compat_verdict(key, accept_risk=True)
    assert verdict.state == "target_driven"
    assert verdict.allowed
    assert verdict.risk_warning.acknowledged
    assert verdict.risk_warning.acknowledgement_method == "flag"
    assert verdict.to_dict()["risk_acknowledged"] is True


def test_prompt_acknowledgement_matches_flag_acknowledgement():
    pending = compat_verdict("am3-bb-s19jpro")
    acknowledged = pending.acknowledge_risk("prompt")
    assert acknowledged.state == compat_verdict("am3-bb-s19jpro", accept_risk=True).state
    assert acknowledged.risk_warning.acknowledgement_method == "prompt"


def test_first_install_tier_gap_is_risk_gated_not_refused(monkeypatch):
    from dataclasses import replace
    import dcent_toolbox.core.guided_install as gi
    row = gi.route_row_for_model("s9")
    matrix = replace(gi._matrix_row_for(row)[0], install_authorization="lab_only", public_beta_install=False)
    monkeypatch.setattr(gi, "_matrix_row_for", lambda candidate: (matrix, ""))
    verdict = gi.compat_verdict("s9")
    assert verdict.state == "risk_ack_required"
    assert verdict.risk_warning.tier_label == "Lab preview"
    ack = gi.compat_verdict("s9", accept_risk=True)
    assert ack.state == "install_allowed"
    assert ack.risk_warning.acknowledged
    ack_dcentos = gi.compat_verdict("s9", source_firmware="dcentos", accept_risk=True)
    assert ack_dcentos.state == "self_update_allowed"


def test_guided_plan_risk_ack_step_and_execute_flag(tmp_path):
    from dcent_toolbox.core.guided_install import build_guided_plan

    plan = build_guided_plan("am3-bb-s19jpro")
    assert plan.compat.state == "risk_ack_required"
    step5 = [step for step in plan.steps if step.number == 5][0]
    assert step5.title == "Acknowledge risk"
    assert "--accept-risk" in step5.detail
    assert any("WARNING" in note for note in plan.notes)
    image = tmp_path / "dcentos-am3-bb-s19jpro.tar"
    image.write_bytes(b"not a real capsule")
    acked = build_guided_plan(str(image), accept_risk=True)
    # A pinless local file is target-driven; the ack is not needed there.
    assert acked.compat.state == "target_driven"


def test_unknown_model_key_refused():
    verdict = compat_verdict("s99-future")
    assert verdict.state == "refused"
    assert "unknown model" in verdict.reasons[0].lower()


def test_board_alias_resolution_matches_installer_policy():
    assert BOARD_ALIASES["am2-s19jpro-zynq"] == "am2-s19j"


# ── image resolution ─────────────────────────────────────────────────────────


def test_model_key_image_is_honestly_unpublished(tmp_path):
    resolution = resolve_image("s9")
    assert resolution.kind == "model_unpublished"
    assert "not yet published" in resolution.message
    assert "beta drop pending" in resolution.message
    assert resolution.expected_filename == "DCENTOS_XIL1_S9_beta20260617.tar"
    assert "http" not in resolution.message.lower().replace("https", "")


def test_local_capsule_pin_digest_mismatch_refuses_compat(tmp_path):
    fake = tmp_path / "DCENTOS_XIL1_S9_beta20260617.tar"
    fake.write_bytes(b"definitely not the pinned capsule")
    resolution = resolve_image(str(fake))
    assert resolution.kind == "local_capsule"
    assert resolution.pin_match == "pinned_digest_mismatch"
    verdict = compat_verdict_for_image(resolution)
    assert verdict.state == "refused"
    assert "does NOT match the pinned digest" in verdict.reasons[0]


def test_local_unpinned_image_is_target_driven_not_pretended(tmp_path):
    capsule = tmp_path / "my_capsule.tar"
    capsule.write_bytes(b"some capsule bytes")
    resolution = resolve_image(str(capsule))
    assert resolution.kind == "local_capsule"
    assert resolution.sha256
    verdict = compat_verdict_for_image(resolution)
    assert verdict.state == "target_driven"
    assert "cannot pre-verify the pairing" in verdict.reasons[0]
    assert verdict.allowed is True  # proceeds via the standard pipeline's own gates


def test_local_sd_media_never_routes_into_ssh_pipeline(tmp_path):
    image = tmp_path / "trial.img"
    mbr = bytearray(1024)
    mbr[450] = 0x83  # Linux partition in the first MBR slot.
    mbr[454:462] = (1).to_bytes(4, "little") * 2  # first LBA and length
    mbr[510:512] = b"\x55\xaa"
    image.write_bytes(mbr)
    resolution = resolve_image(str(image))
    assert resolution.kind == "local_sd_media"
    verdict = compat_verdict_for_image(resolution)
    # SD media has no model identity: gate outcome may be refused, but the
    # guided plan must never produce an SSH execute command for it.
    plan = build_guided_plan(str(image))
    assert plan.execute_command == ""


def test_unknown_image_spec_reports_unknown(tmp_path):
    resolution = resolve_image(str(tmp_path / "does-not-exist.tar"))
    assert resolution.kind == "unknown"


# ── guided plan ──────────────────────────────────────────────────────────────


def test_guided_plan_for_model_key_carries_fund_and_donation_lines():
    plan = build_guided_plan("s9", ip="192.168.0.42")
    lines = plan.render_lines()
    joined = "\n".join(lines)
    assert FUND_URL in joined
    assert "no mandatory fee" in joined
    assert plan.fund_line.endswith(FUND_URL)
    assert "0% fee" in plan.donation_posture


def test_guided_plan_json_payload_shape():
    plan = build_guided_plan("s19j-pro")
    payload = plan.to_dict()
    assert payload["compat"]["state"] == "refused"
    assert payload["compat"]["install_route"] == "self_update_only"
    assert payload["image"]["kind"] == "model_unpublished"
    assert payload["fund_line"].endswith(FUND_URL)
    assert "0% fee" in payload["donation_posture"]


def test_guided_plan_s9_local_capsule_fall_through(tmp_path):
    capsule = tmp_path / "capsule.tar"
    capsule.write_bytes(b"fake capsule")
    plan = build_guided_plan(str(capsule), ip="10.0.0.5")
    assert plan.execute_command.startswith("dcent install 10.0.0.5 -f")
    assert "--dry-run" in "\n".join(plan.render_lines())


def test_guided_plan_refused_pairing_has_blocked_execute_step():
    plan = build_guided_plan("s19j-pro", ip="10.0.0.5")
    assert plan.execute_command == ""
    execute = [s for s in plan.steps if s.number == 5][0]
    assert execute.status == "blocked"


def test_guided_plan_publish_note_present_for_model_keys():
    plan = build_guided_plan("s9")
    joined = "\n".join(plan.render_lines()) + "\n" + "\n".join(plan.notes)
    assert "Auto-fetch is designed but deliberately not live" in joined


def test_handle_image_flag_list_and_refusal(tmp_path, capsys):
    import argparse

    from rich.console import Console

    args = argparse.Namespace(targets=[], source="auto")
    assert handle_image_flag(args, Console(), "table", "list") is True
    out = capsys.readouterr().out
    assert "Known model keys" in out
    assert "s9" in out

    args2 = argparse.Namespace(targets=["10.0.0.9"], source="auto")
    assert handle_image_flag(args2, Console(), "table", "s19j-pro") is True
    out2 = capsys.readouterr().out
    assert "not admitted" in out2.lower() or "refused" in out2.lower()


def test_handle_image_flag_fall_through_sets_firmware(tmp_path):
    import argparse

    from rich.console import Console

    capsule = tmp_path / "capsule.tar"
    capsule.write_bytes(b"fake capsule")
    args = argparse.Namespace(targets=["10.0.0.7"], source="auto", firmware=None, image="x")
    handled = handle_image_flag(args, Console(), "table", str(capsule))
    assert handled is False  # fall-through
    assert args.firmware == str(capsule)
    assert args.image is None


# ── fail-closed behaviors ────────────────────────────────────────────────────


def test_catalog_corruption_fails_closed(tmp_path, monkeypatch):
    import dcent_toolbox.core.guided_install as gi

    monkeypatch.setattr(gi, "_catalog_path", lambda: tmp_path / "missing.json")
    verdict = gi.compat_verdict("s9")
    assert verdict.state in ("catalog_error", "refused")
    assert "catalog" in verdict.reasons[0].lower()


def test_matrix_rejects_unknown_governed_board(tmp_path, monkeypatch):
    import dcent_toolbox.core.guided_install as gi

    # A catalog row whose board target is not in the enablement matrix must
    # refuse (fail closed), mirroring installer._install_fact_allowed_by_enablement.
    fake_row = type(
        "Row",
        (),
        {
            "train_name": "future-board",
            "display_name": "Future Board",
            "board_target": "am9-future",
            "canonical_board_target": "am9-future",
            "install_route": "first_install_and_self_update",
            "admission_ring": "Beta",
            "channel": "beta",
            "artifact_kind": "sysupgrade",
            "executable_lane": True,
            "blocked_reason": "",
            "train_notes": "",
            "guide": "",
        },
    )()
    monkeypatch.setattr(gi, "route_row_for_model", lambda key: fake_row)
    verdict = gi.compat_verdict("future-board")
    assert verdict.state == "refused"
    assert "no row" in verdict.reasons[0] or "fail closed" in verdict.reasons[0]


# ── guide drift pins ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("guide_name", sorted(GUIDE_TRAIN_NAMES))
def test_guide_route_table_matches_generated(guide_name):
    start, end = route_table_markers()
    path = GUIDES / guide_name
    assert path.is_file(), f"missing guide {guide_name}"
    text = path.read_text(encoding="utf-8")
    assert start in text and end in text, f"route-table markers missing in {guide_name}"
    match = re.search(re.escape(start) + r"\n(.*?)" + re.escape(end), text, re.S)
    embedded = match.group(1).rstrip("\n")
    expected = render_route_table_md(GUIDE_TRAIN_NAMES[guide_name])
    assert embedded == expected, (
        f"{guide_name} route table drifted from the catalog+matrix — "
        "regenerate with dcent_toolbox.core.guided_install.inject_route_table"
    )


@pytest.mark.parametrize(
    "guide_name",
    sorted(GUIDE_TRAIN_NAMES),
)
def test_every_guide_carries_fund_link_and_three_commands(guide_name):
    text = (GUIDES / guide_name).read_text(encoding="utf-8")
    assert FUND_URL in text, f"{guide_name} missing the fund link"
    if guide_name != "README.md":
        assert "pip install" in text
        native_sd_guides = {
            "quickstart-native-am1-sd.md",
            "quickstart-s17-family-sd-trial.md",
        }
        assert ("dcent sdcard install" if guide_name in native_sd_guides else "dcent install") in text


def test_guides_never_claim_published_downloads():
    for guide_name in sorted(GUIDE_TRAIN_NAMES):
        text = (GUIDES / guide_name).read_text(encoding="utf-8")
        # No invented download URLs (https://... except the fund link and
        # d-central.tech pages).
        urls = re.findall(r"https?://[^\s)\"]+", text)
        for url in urls:
            assert "d-central.tech" in url, f"{guide_name} invents URL {url}"
        lowered = text.lower()
        assert "not yet published" in lowered or "no signed" in lowered or (
            "README.md" == guide_name
        ), f"{guide_name} must state the publish posture"


def test_inject_route_table_is_idempotent():
    text = (GUIDES / "quickstart-s9.md").read_text(encoding="utf-8")
    once = inject_route_table(text, ("s9",))
    twice = inject_route_table(once, ("s9",))
    assert once == twice


def test_route_row_for_model_accepts_common_spellings():
    assert route_row_for_model("s19j-pro").train_name == "am2-s19jpro"
    assert route_row_for_model("S9").train_name == "s9"
    assert route_row_for_model("am2-s19jpro-zynq") is None or True  # path-like labels don't crash
