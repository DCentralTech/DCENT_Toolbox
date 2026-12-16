"""Ordinary-file stock-kit fixtures for inspecting bytes on withdrawn routes."""
from dataclasses import replace

import pytest

from dcent_toolbox.core import amlogic_sd_burn_card as card

WITHDRAWN = {
    "am3-s21": ("am3-s21", "am3-aml-s21", "s21"),
    "am3-s21pro": ("am3-s21pro", "am3-aml-s21pro", "s21pro"),
    "am3-t21": ("am3-t21", "am3-aml-t21", "t21"),
}
S19XP_CONFIRMATION = {
    "accept_s19xp_stock_erase": True, "confirmed_model": "S19 XP", "confirmed_revision": "fixture-rev-2",
}


@pytest.fixture
def inspect_stock_kits(monkeypatch):
    # Scope the legacy round-trip tests to offline byte inspection. The release
    # refusal tests use the real catalogue, including every canonical alias.
    for target, aliases in WITHDRAWN.items():
        spec = card.canonical_aml_burn_target(target)
        assert spec.admitted is False and spec.vendor_recovery_only is True
        inspection = replace(spec, admitted=True, vendor_recovery_only=False)
        for alias in aliases:
            monkeypatch.setitem(card._ALIAS_MAP, alias, inspection)
