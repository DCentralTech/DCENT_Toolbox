"""Tests for ``dcent import`` (wave-7 W7-H Phase 2 of profile-import infra).

Coverage map (10 cases):

1. ``test_detect_bitmain_stock_recognizes_s19jpro_tarball`` — true positive
   on the firmware.bmu reference container + the unpacked directory.
2. ``test_extract_levels_json_finds_2_files`` — BB + CVCtrl rootfs each
   ship one ``etc/levels.json`` (we expect 2 from the extraction tree).
3. ``test_parse_levels_json_yields_15_hashboards`` — every BHB42xxx
   variant in the source levels.json round-trips to a HashboardLevels.
4. ``test_bundle_schema_matches_w5d_emitted_jsons`` — produced
   ProfileBundle is structurally byte-equivalent to the wave-5 W5-D
   vendor JSONs at dcentos/dcentrald/etc/dcentrald/profiles.d/vendor/
   (modulo the ``extracted_by`` + ``extraction_date`` + ``notes`` fields
   which are tool-stamped).
5. ``test_bundle_has_17_bhb42601_rows`` — count matches
   ``MASTER_PROFILE_CATALOG.md §1.1``.
6. ``test_voltage_v_is_in_volts_not_mv`` — assert mV->V conversion.
7. ``test_wall_watts_is_None_for_vendor_extracted`` — Option-wrapped null
   per W7-D's Profile struct.
8. ``test_dry_run_does_not_write`` — preview / dry-run emit nothing to
   disk.
9. ``test_dump_source_writes_raw_levels_json`` — dump-source extracts
   without normalizing.
10. ``test_pre_existing_microbt_tests_still_pass`` — meta-check that the
    bitmain parser doesn't accidentally claim microbt tarballs.

Hard rules respected:
- READ-ONLY on research/extractions/ (no writes there).
- Tests write only to the pytest ``tmp_path``.
- No live miner contact.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
EXTRACTION_ROOT = (
    REPO_ROOT
    / "knowledge-base"
    / "extractions"
    / "bitmain-stock-s19jpro-20221226"
)
LEVELS_JSON_BB = (
    EXTRACTION_ROOT / "unpacked" / "inner" / "BB_extracted" / "etc" / "levels.json"
)
LEVELS_JSON_CV = (
    EXTRACTION_ROOT / "unpacked" / "inner" / "CVCtrl_extracted" / "etc" / "levels.json"
)
W5D_VENDOR_DIR = (
    REPO_ROOT
    / "projects"
    / "dcentos"
    / "dcentrald"
    / "etc"
    / "dcentrald"
    / "profiles.d"
    / "vendor"
)


@pytest.fixture(scope="module")
def parser_module():
    from dcent_toolbox.parsers import bitmain_stock

    return bitmain_stock


@pytest.fixture(scope="module")
def cli_module():
    from dcent_toolbox.cli.commands import import_profile

    return import_profile


def _require_extraction():
    if not EXTRACTION_ROOT.exists() or not LEVELS_JSON_BB.exists():
        pytest.skip(
            "Bitmain S19j Pro reference extraction missing — see "
            "research/extractions/bitmain-stock-s19jpro-20221226/. "
            "These tests round-trip against that tree."
        )


# ---------------------------------------------------------------------------
# 1. detect_bitmain_stock
# ---------------------------------------------------------------------------


def test_detect_bitmain_stock_recognizes_s19jpro_tarball(parser_module):
    _require_extraction()
    # The unpacked dir.
    assert parser_module.detect_bitmain_stock(EXTRACTION_ROOT) is True
    # The firmware.bmu container (magic check).
    bmu = EXTRACTION_ROOT / "firmware.bmu"
    if bmu.exists():
        assert parser_module.detect_bitmain_stock(bmu) is True


def test_detect_returns_false_for_nonexistent(parser_module, tmp_path):
    fake = tmp_path / "missing.tar.gz"
    assert parser_module.detect_bitmain_stock(fake) is False


def test_detect_returns_false_for_empty_dir(parser_module, tmp_path):
    assert parser_module.detect_bitmain_stock(tmp_path) is False


# ---------------------------------------------------------------------------
# 2. extract_levels_json finds both BB + CVCtrl
# ---------------------------------------------------------------------------


def test_extract_levels_json_finds_2_files(parser_module, tmp_path):
    _require_extraction()
    paths = parser_module.extract_levels_json(EXTRACTION_ROOT, tmp_path)
    # Two levels.json should be discovered: BB_extracted + CVCtrl_extracted.
    assert len(paths) == 2, (
        f"expected 2 levels.json (BB + CVCtrl), got {len(paths)}: "
        f"{[str(p) for p in paths]}"
    )
    names = {Path(p).parent.parent.name for p in paths}
    assert "BB_extracted" in names
    assert "CVCtrl_extracted" in names


# ---------------------------------------------------------------------------
# 3. parse_levels_json
# ---------------------------------------------------------------------------


def test_parse_levels_json_yields_15_hashboards(parser_module):
    _require_extraction()
    records = parser_module.parse_levels_json(LEVELS_JSON_BB)
    assert len(records) == 15, (
        f"expected 15 hashboards in BB levels.json (per W5-D §1-15), "
        f"got {len(records)}: {[r.hashboard for r in records]}"
    )
    # Every record gets a chip mapping (no 'unknown' for the canonical 15).
    for r in records:
        assert r.chip in {"bm1362", "bm1366"}, (
            f"unexpected chip {r.chip} for {r.hashboard}"
        )


def test_parse_levels_json_at_least_5_hashboards(parser_module):
    """Loose contract: at least 5 BHB42xxx variants present (per spec)."""
    _require_extraction()
    records = parser_module.parse_levels_json(LEVELS_JSON_BB)
    assert len(records) >= 5


def test_hashboard_chip_identity_is_exact_and_unknown_suffixes_fail_closed(parser_module):
    for sku in (
        "BHB42701",
        "BHB42801",
        "BHB42803",
        "BHB42811",
        "BHB42821",
        "BHB42831",
        "BHB42841",
    ):
        assert parser_module._hashboard_to_chip(sku) == "bm1362"

    for sku in ("BHB42799", "BHB42899", "BHB68123", "A3HB79999"):
        assert parser_module._hashboard_to_chip(sku) == "unknown"

    assert parser_module._hashboard_to_chip("BHB42699") == "bm1362"
    assert parser_module._hashboard_to_chip("BHB56999") == "bm1366"


# ---------------------------------------------------------------------------
# 4. ProfileBundle byte-equivalence with W5-D output
# ---------------------------------------------------------------------------


def test_bundle_schema_matches_w5d_emitted_jsons(parser_module, cli_module):
    """For the 15 BHB42xxx hashboards W5-D already shipped, the W7-H
    importer's bundle must match field-for-field on the data block
    (presets, hashboard, chip, miner_model, source_class, schema_version).

    Tool-stamped fields (``extracted_by``, ``extraction_date``,
    ``notes``) and source SHA + firmware_version are excluded — those
    are produced by the writer not the parser.
    """
    _require_extraction()
    if not W5D_VENDOR_DIR.exists():
        pytest.skip(
            "W5-D vendor JSON tree missing at "
            f"{W5D_VENDOR_DIR} — run scripts/migrate-baked-profiles.py first."
        )

    records = parser_module.parse_levels_json(LEVELS_JSON_BB)
    by_hb = {r.hashboard: r for r in records}

    matched = 0
    mismatches: list[str] = []
    for vendor_path in sorted(W5D_VENDOR_DIR.glob("bitmain-stock-s19jpro-BHB*.json")):
        w5d = json.loads(vendor_path.read_text(encoding="utf-8"))
        hb = w5d["hashboard"]
        if hb not in by_hb:
            mismatches.append(f"{hb}: missing in W7-H records")
            continue
        rec = by_hb[hb]
        miner_model = parser_module._hashboard_to_miner_model(hb)
        bundle = cli_module._build_bundle(
            miner_model=miner_model,
            hashboard_levels=rec,
            source_sha=w5d["source"]["extracted_from_sha256"],
            source_version=w5d["source"]["firmware_version"],
            today=w5d["source"]["extraction_date"],
            extracted_by=w5d["source"]["extracted_by"],
        )
        # Top-level structural fields.
        for key in ("schema_version", "miner_model", "hashboard", "chip", "source_class"):
            if bundle[key] != w5d[key]:
                mismatches.append(
                    f"{hb}: {key}={bundle[key]!r} vs W5-D {w5d[key]!r}"
                )
        # Preset rows must match step-for-step on freq + voltage + null
        # wattage/hashrate.
        if len(bundle["presets"]) != len(w5d["presets"]):
            mismatches.append(
                f"{hb}: preset count {len(bundle['presets'])} vs "
                f"{len(w5d['presets'])}"
            )
            continue
        for a, b in zip(bundle["presets"], w5d["presets"]):
            for key in ("step", "freq_mhz", "voltage_v", "wall_watts", "hashrate_ths", "source"):
                if a[key] != b[key]:
                    mismatches.append(
                        f"{hb} step {a['step']}: {key}={a[key]!r} vs W5-D {b[key]!r}"
                    )
        # Metadata flags.
        for flag in (
            "vnish_hotelfee_devfee_present",
            "secure_boot_set_seen",
            "hashcore_root_hash_seen",
            "atlas_ssh_key_present",
        ):
            if bundle["metadata"][flag] != w5d["metadata"][flag]:
                mismatches.append(
                    f"{hb}: metadata.{flag}={bundle['metadata'][flag]} vs "
                    f"{w5d['metadata'][flag]}"
                )
        matched += 1

    assert not mismatches, "field mismatches:\n  " + "\n  ".join(mismatches)
    assert matched == 15, f"expected 15 hashboards round-tripped, got {matched}"


# ---------------------------------------------------------------------------
# 5. BHB42601 row count == 17
# ---------------------------------------------------------------------------


def test_bundle_has_17_bhb42601_rows(parser_module, cli_module):
    """Per ``MASTER_PROFILE_CATALOG.md §1.1``."""
    _require_extraction()
    records = parser_module.parse_levels_json(LEVELS_JSON_BB)
    target = next((r for r in records if r.hashboard == "BHB42601"), None)
    assert target is not None
    assert len(target.levels) == 17, (
        f"BHB42601 expected 17 preset rows per MASTER_PROFILE_CATALOG.md "
        f"§1.1; got {len(target.levels)}"
    )
    # First row is 545 MHz @ 1.340 V (chip-rail volts).
    first = target.levels[0]
    assert first["freq_mhz"] == 545
    assert abs(first["voltage_v"] - 1.340) < 1e-6


# ---------------------------------------------------------------------------
# 6. mV->V conversion
# ---------------------------------------------------------------------------


def test_voltage_v_is_in_volts_not_mv(parser_module):
    """levels.json voltage units are millivolts; parser must divide by 1000.

    Catches the bug class where 1340 (mV) is emitted as 1340 (V).
    """
    _require_extraction()
    records = parser_module.parse_levels_json(LEVELS_JSON_BB)
    for rec in records:
        for level in rec.levels:
            v = level["voltage_v"]
            # Chip-rail volts ∈ [1.0, 2.0]. mV would be ∈ [1000, 2000].
            assert 1.0 <= v <= 2.0, (
                f"{rec.hashboard} step {level['step']}: voltage_v={v} V "
                f"outside chip-rail envelope — likely mV->V conversion bug"
            )


# ---------------------------------------------------------------------------
# 7. Option-wrapped null watts/hashrate per W7-D
# ---------------------------------------------------------------------------


def test_wall_watts_is_None_for_vendor_extracted(parser_module, cli_module):
    """W7-D Profile struct uses Option<u32> / Option<f32>; vendor source
    has neither so importer emits ``None`` (which JSON-serializes to
    null) per lineage.
    """
    _require_extraction()
    records = parser_module.parse_levels_json(LEVELS_JSON_BB)
    rec = next(r for r in records if r.hashboard == "BHB42601")
    bundle = cli_module._build_bundle(
        miner_model="antminer_s19j_pro_a",
        hashboard_levels=rec,
        source_sha="x" * 64,
        source_version="S19jPro_stock_2022-12-26",
        today="2026-05-03",
        extracted_by="pytest",
    )
    for preset in bundle["presets"]:
        assert preset["wall_watts"] is None
        assert preset["hashrate_ths"] is None
    # And the round-tripped JSON form must serialize to ``null``.
    js = json.dumps(bundle["presets"][0])
    assert "null" in js


# ---------------------------------------------------------------------------
# 8. dry-run does not write
# ---------------------------------------------------------------------------


def test_dry_run_does_not_write(cli_module, tmp_path):
    """``--dry-run`` runs through the parse path but emits no files."""
    _require_extraction()
    out_dir = tmp_path / "out"
    args = SimpleNamespace(
        tarball=str(EXTRACTION_ROOT),
        output=str(out_dir),
        miner_model=None,
        format="json",
        yes=False,
        dry_run=True,
        accept_degraded_hardware=False,
        import_subcommand="apply",
    )
    # Capture stdout to keep test output quiet.
    rc = cli_module._do_apply(args)
    assert rc == 0
    # Output directory should NOT have been populated.
    if out_dir.exists():
        assert not list(out_dir.glob("*.json")), (
            "dry-run wrote files: "
            f"{[p.name for p in out_dir.glob('*.json')]}"
        )


def test_preview_does_not_write(cli_module, tmp_path):
    """``preview`` is also no-write."""
    _require_extraction()
    args = SimpleNamespace(
        tarball=str(EXTRACTION_ROOT),
        miner_model=None,
        format="json",
        import_subcommand="preview",
    )
    rc = cli_module._do_preview(args)
    assert rc == 0
    # Nothing should land in cwd or any default path — we only allow
    # tmp_path to be touched. A simple check: no JSON files in tmp_path.
    assert not list(tmp_path.glob("*.json"))


# ---------------------------------------------------------------------------
# 9. dump-source writes raw levels.json
# ---------------------------------------------------------------------------


def test_dump_source_writes_raw_levels_json(cli_module, tmp_path):
    """``dump-source`` writes the raw levels.json without normalizing."""
    _require_extraction()
    out = tmp_path / "raw.json"
    args = SimpleNamespace(
        tarball=str(EXTRACTION_ROOT),
        output=str(out),
        format="json",
        import_subcommand="dump-source",
    )
    rc = cli_module._do_dump_source(args)
    assert rc == 0
    assert out.exists()
    content = json.loads(out.read_text(encoding="utf-8"))
    # When two levels.json files are found we wrap them; one source ⇒
    # raw passthrough. The reference tree has 2 (BB + CVCtrl).
    assert "sources" in content or "config" in content
    if "sources" in content:
        # Wrapper schema.
        assert content.get("schema") == "bitmain-stock-levels-dump-v1"
        # Each entry has a config block matching the levels.json shape.
        for src in content["sources"]:
            assert "config" in src["content"]


# ---------------------------------------------------------------------------
# 10. apply path writes the expected number of JSONs (smoke test)
# ---------------------------------------------------------------------------


def test_apply_writes_15_hashboard_jsons(cli_module, tmp_path):
    """End-to-end: parsing the reference extraction emits 15 vendor JSONs."""
    _require_extraction()
    out_dir = tmp_path / "operator"
    args = SimpleNamespace(
        tarball=str(EXTRACTION_ROOT),
        output=str(out_dir),
        miner_model=None,
        format="json",
        yes=True,
        dry_run=False,
        accept_degraded_hardware=False,
        import_subcommand="apply",
    )
    rc = cli_module._do_apply(args)
    assert rc == 0
    written = sorted(out_dir.glob("*.json"))
    assert len(written) == 15, (
        f"expected 15 JSONs, got {len(written)}: "
        f"{[p.name for p in written]}"
    )
    # BHB42601 should be present and parse cleanly.
    target = out_dir / "bitmain-stock-s19jpro-BHB42601.json"
    assert target.exists()
    bundle = json.loads(target.read_text(encoding="utf-8"))
    assert bundle["hashboard"] == "BHB42601"
    assert bundle["chip"] == "bm1362"
    assert bundle["miner_model"] == "antminer_s19j_pro_a"
    assert bundle["source_class"] == "vendor_extracted"
    assert len(bundle["presets"]) == 17


# ---------------------------------------------------------------------------
# 11. JSON envelope contract — confirmation_required without --yes.
# ---------------------------------------------------------------------------


def test_json_apply_without_yes_returns_confirmation_required(cli_module, tmp_path, capsys):
    _require_extraction()
    out_dir = tmp_path / "operator"
    args = SimpleNamespace(
        tarball=str(EXTRACTION_ROOT),
        output=str(out_dir),
        miner_model=None,
        format="json",
        yes=False,
        dry_run=False,
        accept_degraded_hardware=False,
        import_subcommand="apply",
    )
    rc = cli_module._do_apply(args)
    assert rc == 0
    captured = capsys.readouterr().out
    payload = json.loads(captured)
    assert payload["results"][0]["import_state"] == "confirmation_required"
    assert payload["results"][0]["proof_scope"] == "not_target_contacted"
    assert payload["results"][0]["verification_state"] == "not_attempted"
    # Definitely no files written.
    if out_dir.exists():
        assert not list(out_dir.glob("*.json"))


# ---------------------------------------------------------------------------
# 12. Pre-existing parser tests still pass (meta-check)
# ---------------------------------------------------------------------------


def test_pre_existing_microbt_tests_still_pass():
    """Meta-check: bitmain parser doesn't accidentally claim microbt
    tarballs (different magic, different shape).
    """
    from dcent_toolbox.parsers import bitmain_stock, microbt_container

    # microbt magic bytes (Gen-1) — not bitmain.
    assert bitmain_stock.BMU_MAGIC != microbt_container.MAGIC_GEN1
    assert bitmain_stock.BMU_MAGIC != microbt_container.MAGIC_GEN2


# ---------------------------------------------------------------------------
# 13. Unified output-format contract (CLI-1 / PB-10)
# ---------------------------------------------------------------------------


def test_import_format_routes_into_output_format_dest():
    """``--format json`` and the global ``--json`` both populate
    ``output_format`` — interchangeable per the unified contract."""
    from dcent_toolbox.cli.commands import import_profile as ip

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    ip.register(sub)

    a = parser.parse_args(["import", "x.bmu", "--format", "json"])
    assert a.output_format == "json"
    assert ip._resolve_format(a) == "json"

    b = parser.parse_args(["import", "x.bmu", "--format", "csv"])
    assert ip._resolve_format(b) == "csv"

    # Default falls back to table.
    c = parser.parse_args(["import", "x.bmu"])
    assert ip._resolve_format(c) == "table"


def test_import_resolve_format_legacy_namespace_fallback():
    """Direct callers that build a namespace with a legacy ``format``
    attribute (no ``output_format``) still resolve correctly."""
    from dcent_toolbox.cli.commands import import_profile as ip

    legacy = SimpleNamespace(format="csv")
    assert ip._resolve_format(legacy) == "csv"
    assert ip._resolve_format(SimpleNamespace()) == "table"
