"""Exercise production stock-card admission with only base-compatible imports."""

import argparse
import json

import pytest

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import amlogic_sd_burn_card as card
from dcent_toolbox.core.amlogic_sd_burn_card import (
    AML_BURN_CARD_TARGETS,
    AmlSdBurnCardError,
    compose_aml_burn_card,
    plan_aml_burn_card,
)


@pytest.mark.parametrize("spec", [row for row in AML_BURN_CARD_TARGETS
                                  if row.canonical in {"am3-s21", "am3-s21pro", "am3-t21"}],
                         ids=lambda row: row.canonical)
def test_withdrawn_vendor_card_refuses_every_alias_and_stale_plan(spec, tmp_path, capsys):
    output = tmp_path / "stale.img"
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers(dest="command"))
    for alias in spec.aliases:
        plan = plan_aml_burn_card(alias, tmp_path / "stock.zip")
        assert not plan["admitted"] and "vendor SD/USB recovery" in plan["refusal"]
        stale = dict(plan, target=alias, state="plan_ready", admitted=True)
        with pytest.raises(AmlSdBurnCardError, match="vendor SD/USB recovery"):
            compose_aml_burn_card(stale, output, accept_s19xp_stock_erase=True,
                                  confirmed_model=spec.canonical, confirmed_revision="fixture-rev1")
        args = parser.parse_args(["sdcard", "aml-burn", alias, "--output", str(output), "--output-format", "json"])
        args.func(args)
        answer = json.loads(capsys.readouterr().out)
        assert answer["success"] is False and "vendor SD/USB recovery" in answer["error"]
        assert list(tmp_path.iterdir()) == []


def test_s19xp_compose_requires_named_erase_model_and_physical_revision(tmp_path, monkeypatch):
    def unexpected_materialization(*args, **kwargs):
        pytest.fail("an unconfirmed S19 XP plan reached archive materialization")

    monkeypatch.setattr(card, "_admit_stock_burn_inputs", unexpected_materialization)
    plan = {"target": "am3-s19xp", "state": "plan_ready", "admitted": True,
            "stock_archive_path": str(tmp_path / "archive.zip")}
    for consent in ({}, {"accept_s19xp_stock_erase": True}, {"accept_s19xp_stock_erase": True,
                    "confirmed_model": "s21", "confirmed_revision": "fixture-rev1"}):
        with pytest.raises(AmlSdBurnCardError, match="--accept-s19xp-stock-erase"):
            compose_aml_burn_card(plan, tmp_path / "card.img", **consent)
        assert list(tmp_path.iterdir()) == []
