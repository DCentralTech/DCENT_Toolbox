import json
from pathlib import Path

from dcent_toolbox.core.antminer_roadmap import (
    ANTMINER_RE_VARIANTS_S9_TO_S21,
    build_antminer_roadmap_dict,
    build_antminer_variant_discovery,
)


def _typed_re_rows():
    path = Path(__file__).parents[2] / "dcentos" / "docs" / "architecture" / "dcentrald_re_catalog_surface_registry.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    module = next(item for item in data["modules"] if item["module"] == "model_catalog")
    return [row for row in module["model_rows"] if row["slug"] != "s23"]


def test_every_typed_s9_s21_re_variant_is_operator_visible():
    typed = {(row["slug"], row["strength"]) for row in _typed_re_rows()}
    mirrored = {(slug, strength) for slug, _model, strength in ANTMINER_RE_VARIANTS_S9_TO_S21}
    visible = {row["slug"] for row in build_antminer_variant_discovery()}
    assert mirrored == typed
    assert visible == {slug for slug, _strength in typed}


def test_variant_discovery_separates_identity_from_installability():
    rows = build_antminer_variant_discovery()
    assert len(rows) == len({row["slug"] for row in rows})
    for row in rows:
        assert row["identity_is_authority"] is False
        assert row["install_availability"] in {"available", "unavailable"}
        assert row["install_maturity"] in {"supported", "experimental", "not_applicable"}
        assert row["next_step"]
        if row["install_availability"] == "unavailable":
            assert row["install_maturity"] == "not_applicable"


def test_roadmap_json_publishes_variant_discovery():
    payload = build_antminer_roadmap_dict()
    assert payload["variants"] == list(build_antminer_variant_discovery())
    assert "never authorizes" in payload["identity_note"]
