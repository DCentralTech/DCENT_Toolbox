# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the per-(board × method) install classification single source."""

from __future__ import annotations

import pytest

from dcent_toolbox.core import board_catalog
from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix
from dcent_toolbox.core.install_methods import (
    FORBIDDEN_GENERIC_CLAIMS,
    InstallMethod,
    MethodClass,
    classifications_for,
    classify,
    human_board_label,
    iter_classifications,
    recommended_method,
    uart_board_class_token,
    user_confidence_label,
)


# ── Anchor classifications (the two beta boards) ─────────────────────────────
def test_s9_network_is_supported_and_recommended():
    c = classify("am1-s9", InstallMethod.NETWORK_OTA)
    assert c.klass is MethodClass.PUBLIC_BETA_SUPPORTED
    assert c.recommended is True
    assert c.confidence_label == "Recommended"


def test_s9_sd_is_supported():
    c = classify("am1-s9", InstallMethod.SD_CARD)
    assert c.klass is MethodClass.PUBLIC_BETA_SUPPORTED


def test_s19jpro_zynq_network_is_experimental_not_recommended():
    c = classify("am2-s19jpro-zynq", InstallMethod.NETWORK_OTA)
    assert c.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL
    assert c.recommended is False
    assert c.confidence_label == "Experimental"


def test_s19jpro_zynq_sd_is_guarded_lab_media_not_recommended():
    c = classify("am2-s19jpro-zynq", InstallMethod.SD_CARD)
    assert c.klass is MethodClass.DEVELOPER_PREVIEW
    assert "cold boot remain unwitnessed" in c.reason
    assert c.recommended is False


def test_s17pro_policy_is_narrowed_by_missing_network_package():
    network = classify("am2-s17p", InstallMethod.NETWORK_OTA)
    sd_card = classify("am2-s17p", InstallMethod.SD_CARD)

    assert network.klass is MethodClass.DRY_RUN_ONLY
    assert sd_card.klass is MethodClass.DEVELOPER_PREVIEW
    assert "sysupgrade package are absent" in network.reason
    assert network.recommended is False
    assert sd_card.recommended is False


@pytest.mark.parametrize(
    "target",
    ["am1-s9d", "am1-t9plus", "am1-s11"],
)
def test_am1_sibling_host_artifacts_are_visible_but_never_boot_recommended(target):
    cell = classify(target, InstallMethod.SD_CARD)
    assert cell.klass is MethodClass.DRY_RUN_ONLY
    assert cell.recommended is False


@pytest.mark.parametrize("target", ["am1-s15", "am1-t15"])
def test_bm1391_qualified_external_media_remains_experimental(target):
    policy = next(row for row in load_enablement_matrix() if row.board_target == target)
    assert policy.external_media_write_allowed and policy.external_media_authorization == "lab_only"
    assert not policy.persistent_update_allowed and not policy.public_beta_install
    cell = classify(target, InstallMethod.SD_CARD)
    assert cell.klass is MethodClass.DEVELOPER_PREVIEW and not cell.recommended
    assert "qualified BM1391" in cell.reason


@pytest.mark.parametrize("target", ["am1-s9i", "am1-s9j"])
def test_exact_s9_siblings_are_experimental_removable_boot_routes(target):
    cell = classify(target, InstallMethod.SD_CARD)
    assert cell.klass is MethodClass.DEVELOPER_PREVIEW
    assert cell.confidence_label == "Experimental"
    assert cell.recommended is False
    assert "guarded raw-card writer" in cell.reason


def test_am1_s9se_is_detect_only_never_flashable():
    from dcent_toolbox.core.install_methods import native_am1_sd_available
    network = classify("am1-s9se", InstallMethod.NETWORK_OTA)
    sd_card = classify("am1-s9se", InstallMethod.SD_CARD)
    assert network.klass is MethodClass.DETECT_ONLY
    assert sd_card.klass is (MethodClass.DEVELOPER_PREVIEW if native_am1_sd_available("am1-s9se") else MethodClass.DETECT_ONLY)
    assert network.recommended is False
    assert sd_card.recommended is False


def test_uart_is_never_supported_for_any_board():
    # UART rescue is advanced/recovery only — it must never be Public Beta
    # Supported anywhere, or the "recovery only" honesty breaks.
    for row in iter_classifications():
        if row.method is InstallMethod.UART_RESCUE:
            assert row.klass is not MethodClass.PUBLIC_BETA_SUPPORTED


# ── Safety: base S19 must not inherit S19 Pro ────────────────────────────────
def test_base_s19_is_detect_only_not_flashable():
    for method in (InstallMethod.NETWORK_OTA, InstallMethod.SD_CARD):
        c = classify("am2-s19", method)
        assert c.klass is MethodClass.DETECT_ONLY
        assert c.recommended is False


# ── Structural impossibility is honest ───────────────────────────────────────
@pytest.mark.parametrize("target", ["amlogic-s19j", "amlogic-s21", "cv1835-s19jpro"])
def test_amlogic_cv1835_sd_is_not_applicable(target):
    c = classify(target, InstallMethod.SD_CARD)
    assert c.klass is MethodClass.NOT_APPLICABLE


def test_amlogic_usb_otg_is_advanced_exact_recovery_not_generic_install():
    recovery = classify("am3-s21pro", InstallMethod.USB_OTG)
    assert recovery.klass is MethodClass.DEVELOPER_PREVIEW
    assert "genuine signed pre-lock image" in recovery.reason
    assert recovery.recommended is False

    assert classify("am2-s19pro", InstallMethod.USB_OTG).klass is MethodClass.NOT_APPLICABLE


def test_s19k_does_not_inherit_generic_amlogic_usb_otg_recovery():
    for target in ("am3-s19k", "amlogic-s19k", "am3-aml-s19kpro"):
        recovery = classify(target, InstallMethod.USB_OTG)
        assert recovery.klass is MethodClass.DETECT_ONLY
        assert "No exact S19k A113D USB-OTG recovery executor" in recovery.reason
        assert recovery.recommended is False


# ── S23 must never look installable ──────────────────────────────────────────
def test_s23_never_supported_or_experimental():
    for method in InstallMethod:
        c = classify("future-s23", method)
        assert c.klass not in (
            MethodClass.PUBLIC_BETA_SUPPORTED,
            MethodClass.PUBLIC_BETA_EXPERIMENTAL,
        )
        assert c.recommended is False


# ── Fail-closed default for unlisted / unknown targets ───────────────────────
def test_unknown_target_defaults_not_yet_mapped():
    c = classify("totally-made-up-board", InstallMethod.NETWORK_OTA)
    assert c.klass is MethodClass.NOT_YET_MAPPED
    assert c.recommended is False


def test_unlisted_but_known_installable_defaults_detect_only():
    # A catalog target with no explicit row must never default to Supported.
    listed = {(r.board_target, r.method) for r in iter_classifications()}
    for descriptor in board_catalog.iter_boards():
        if not descriptor.installable:
            continue
        # Antminer only — ESP/whatsminer/avalon are out of this matrix's scope.
        if board_catalog.device_family_for_board_target(descriptor.board_target) != "antminer":
            continue
        c = classify(descriptor.board_target, InstallMethod.NETWORK_OTA)
        assert (
            c.klass is not MethodClass.PUBLIC_BETA_SUPPORTED
            or (descriptor.board_target, InstallMethod.NETWORK_OTA) in listed
        )
        if (descriptor.board_target, InstallMethod.NETWORK_OTA) not in listed:
            assert c.klass in (MethodClass.DETECT_ONLY, MethodClass.NOT_YET_MAPPED)


# ── recommended_method steering ──────────────────────────────────────────────
def test_recommended_method_s9_reachable_is_network():
    assert recommended_method("am1-s9", network_reachable=True) is InstallMethod.NETWORK_OTA


def test_recommended_method_s9_unreachable_falls_back_to_sd():
    assert recommended_method("am1-s9", network_reachable=False) is InstallMethod.SD_CARD


def test_recommended_method_s19jpro_never_steers_to_unproven_sd_boot():
    # The network route is Experimental, but the SD result is artifact-only:
    # never steer an operator toward booting it as a fallback.
    assert (
        recommended_method("am2-s19jpro-zynq", network_reachable=True) is InstallMethod.NETWORK_OTA
    )


def test_recommended_method_unknown_is_none():
    assert recommended_method("future-s23", network_reachable=True) is None


# ── Human label ──────────────────────────────────────────────────────────────
def test_human_board_label_s9():
    assert human_board_label("am1-s9") == "Antminer S9 · Xilinx control board"


def test_human_board_label_beaglebone():
    assert human_board_label("am3-bb-s19jpro") == "Antminer S19j Pro · BeagleBone control board"


def test_human_board_label_unknown_is_truthful_not_crash():
    assert human_board_label("nope") == "nope"


# ── UART board-class mapping ─────────────────────────────────────────────────
def test_uart_class_mapping():
    assert uart_board_class_token("am1-s9") == "zynq_s9"
    assert uart_board_class_token("am2-s19jpro-zynq") == "zynq_s17"
    assert uart_board_class_token("am3-bb-s19jpro") == "am335x_bb18"
    assert uart_board_class_token("amlogic-s21") is None
    assert uart_board_class_token("cv1835-s19jpro") is None


def test_uart_class_tokens_are_real_uartboardclass_values():
    # Guard against drift from locked_install.uboot_console.UartBoardClass.
    from dcent_toolbox.locked_install.uboot_console import UartBoardClass

    valid = {m.value for m in UartBoardClass}
    for target in ("am1-s9", "am2-s19jpro-zynq", "am3-bb-s19jpro"):
        assert uart_board_class_token(target) in valid


def test_held_xilinx_archive_profiles_never_inherit_generic_uart_wiring():
    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )

    for profile in held_xilinx_media_profiles():
        assert uart_board_class_token(profile.board_target) is None


# ── classifications_for + vocabulary coverage ────────────────────────────────
def test_classifications_for_returns_all_three_methods():
    d = classifications_for("am1-s9")
    assert set(d.keys()) == set(InstallMethod)


def test_every_boarddesc_target_has_exactly_one_cell_per_method():
    rows = iter_classifications()
    keys = [(row.board_target, row.method) for row in rows]
    assert len(keys) == len(set(keys))

    for policy in load_enablement_matrix():
        cells = [row for row in rows if row.board_target == policy.board_target]
        assert {row.method for row in cells} == set(InstallMethod)
        assert len(cells) == len(InstallMethod)


def test_exact_amlogic_tui_aliases_consume_canonical_lab_policy():
    # Exact classic S19j AML carries the am3-s19jpro-aml sysupgrade recipe.
    # History: the 2026-08-15 S21 OTA rail promotion briefly admitted
    # am3-s19jpro-aml to the toolbox-update set; the 2026-09 Amlogic
    # honesty pass (board_desc AMLOGIC_PACKAGE_ONLY_ENABLEMENT) then
    # withdrew it — held vendor firmware binds identity and the shared
    # runtime ABI but is no live witness for a DCENT_OS rootfs-window
    # install, so the canonical matrix derives persistent_update_allowed
    # =False (storage unknown, mechanism none, sysupgrade artifact stays
    # experimental) until a witnessed install lands. The alias must
    # project that SAME canonical policy — all writes denied.
    s19j_policy = next(row for row in load_enablement_matrix() if row.board_target == "am3-s19jpro-aml")
    assert s19j_policy.persistent_update_allowed is False
    assert s19j_policy.install_authorization == "denied"
    assert s19j_policy.artifact_kind == "sysupgrade"
    assert s19j_policy.artifact_maturity == "experimental"
    assert s19j_policy.external_media_write_allowed is False
    assert s19j_policy.public_beta_install is False
    assert classify("am3-aml-s19jpro", InstallMethod.NETWORK_OTA).klass is MethodClass.DETECT_ONLY
    assert classify("am3-aml-s19jpro", InstallMethod.SD_CARD).klass is MethodClass.NOT_APPLICABLE
    for target in (
        "am3-aml-s19jproplus",
        "am3-aml-s21",
        "am3-aml-s21pro",
    ):
        network = classify(target, InstallMethod.NETWORK_OTA)
        sd_card = classify(target, InstallMethod.SD_CARD)
        assert network.klass is MethodClass.HIDDEN_BEHIND_FLAG
        assert sd_card.klass is MethodClass.NOT_APPLICABLE
        assert not network.recommended

    s19k_network = classify("am3-aml-s19kpro", InstallMethod.NETWORK_OTA)
    assert s19k_network.klass is MethodClass.HIDDEN_BEHIND_FLAG
    assert not s19k_network.recommended
    assert (
        classify("am3-aml-s19kpro", InstallMethod.SD_CARD).klass
        is MethodClass.NOT_APPLICABLE
    )

    for target in (
        "am3-aml-s19xp",
        "am3-aml-s19jxp",
        "am3-aml-s21xp",
        "am3-aml-t21",
    ):
        assert classify(target, InstallMethod.NETWORK_OTA).klass is MethodClass.DETECT_ONLY
        assert classify(target, InstallMethod.SD_CARD).klass is MethodClass.NOT_APPLICABLE


def test_every_class_has_a_confidence_label():
    for klass in MethodClass:
        assert user_confidence_label(klass)


def test_forbidden_claims_are_lowercase_for_case_insensitive_matching():
    for phrase in FORBIDDEN_GENERIC_CLAIMS:
        assert phrase == phrase.lower()
