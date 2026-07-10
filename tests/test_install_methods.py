# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the per-(board × method) install classification single source."""

from __future__ import annotations

import pytest

from dcent_toolbox.core import board_catalog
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


def test_s19jpro_zynq_sd_is_experimental():
    c = classify("am2-s19jpro-zynq", InstallMethod.SD_CARD)
    assert c.klass is MethodClass.PUBLIC_BETA_EXPERIMENTAL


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
        if board_catalog.device_family_for_board_target(
            descriptor.board_target
        ) != "antminer":
            continue
        c = classify(descriptor.board_target, InstallMethod.NETWORK_OTA)
        assert c.klass is not MethodClass.PUBLIC_BETA_SUPPORTED or (
            descriptor.board_target, InstallMethod.NETWORK_OTA
        ) in listed
        if (descriptor.board_target, InstallMethod.NETWORK_OTA) not in listed:
            assert c.klass in (MethodClass.DETECT_ONLY, MethodClass.NOT_YET_MAPPED)


# ── recommended_method steering ──────────────────────────────────────────────
def test_recommended_method_s9_reachable_is_network():
    assert recommended_method("am1-s9", network_reachable=True) is InstallMethod.NETWORK_OTA


def test_recommended_method_s9_unreachable_falls_back_to_sd():
    assert recommended_method("am1-s9", network_reachable=False) is InstallMethod.SD_CARD


def test_recommended_method_s19jpro_prefers_sd_over_experimental_network():
    # Both network + SD are Experimental for AM2 s19jpro; the fallback order
    # prefers a usable SD image over the recovery-gear-gated network path.
    assert recommended_method("am2-s19jpro-zynq", network_reachable=True) is InstallMethod.SD_CARD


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


# ── classifications_for + vocabulary coverage ────────────────────────────────
def test_classifications_for_returns_all_three_methods():
    d = classifications_for("am1-s9")
    assert set(d.keys()) == set(InstallMethod)


def test_every_class_has_a_confidence_label():
    for klass in MethodClass:
        assert user_confidence_label(klass)


def test_forbidden_claims_are_lowercase_for_case_insensitive_matching():
    for phrase in FORBIDDEN_GENERIC_CLAIMS:
        assert phrase == phrase.lower()
