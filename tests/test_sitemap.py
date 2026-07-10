"""Tests for the site map + rack heatmap (W10).

Coverage:
- CSV parse + validation (good rows + every malformed class),
- the rack/row/position grid layout (sparse + dense, natural ordering),
- hot/cold classification thresholds (band edges + offline),
- telemetry join (max-temp, hashrate, missing-miner = offline),
- HTML export structure (self-contained, contains the heat cells).

All offline — no network, no miners. Telemetry is a mock dict injected via
the pure ``build_sitemap`` / ``load_sitemap`` seam, and the CLI command's
live poll is monkeypatched so the dispatch path never touches a backend.
"""

from __future__ import annotations

import argparse

import pytest

from dcent_toolbox.core import sitemap as sm


GOOD_CSV = """ip,site,rack,row,position
192.168.1.10,laval,rack1,0,0
192.168.1.11,laval,rack1,0,1
192.168.1.12,laval,rack1,1,0
192.168.1.20,laval,rack2,0,0
"""


# ---------------------------------------------------------------------------
# CSV parse + validation
# ---------------------------------------------------------------------------

def test_parse_good_csv():
    placements = sm.parse_layout_csv(GOOD_CSV)
    assert len(placements) == 4
    p = placements[0]
    assert p.ip == "192.168.1.10"
    assert p.site == "laval"
    assert p.rack == "rack1"
    assert p.row == 0 and p.position == 0


def test_parse_tolerates_header_case_whitespace_and_extra_columns():
    text = " IP , Site , RACK , Row , Position , note\n10.0.0.1,s,r,2,3,hi\n"
    placements = sm.parse_layout_csv(text)
    assert len(placements) == 1
    assert placements[0].ip == "10.0.0.1"
    assert placements[0].row == 2 and placements[0].position == 3


def test_parse_skips_comment_and_blank_lines():
    text = (
        "# my facility\n"
        "ip,site,rack,row,position\n"
        "\n"
        "10.0.0.1,s,r,0,0\n"
        "  # a comment in the body\n"
        "10.0.0.2,s,r,0,1\n"
    )
    placements = sm.parse_layout_csv(text)
    assert len(placements) == 2


def test_parse_empty_string_raises():
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("")
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("   \n  \n")


def test_parse_header_only_raises():
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("ip,site,rack,row,position\n")


def test_parse_missing_column_raises():
    text = "ip,site,rack,row\n10.0.0.1,s,r,0\n"   # no position
    with pytest.raises(sm.LayoutError) as exc:
        sm.parse_layout_csv(text)
    assert "position" in str(exc.value)


def test_parse_empty_ip_raises():
    text = "ip,site,rack,row,position\n,s,r,0,0\n"
    with pytest.raises(sm.LayoutError) as exc:
        sm.parse_layout_csv(text)
    assert "ip" in str(exc.value).lower()


def test_parse_empty_site_or_rack_raises():
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("ip,site,rack,row,position\n10.0.0.1,,r,0,0\n")
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("ip,site,rack,row,position\n10.0.0.1,s,,0,0\n")


def test_parse_non_integer_row_raises():
    text = "ip,site,rack,row,position\n10.0.0.1,s,r,top,0\n"
    with pytest.raises(sm.LayoutError) as exc:
        sm.parse_layout_csv(text)
    assert "row" in str(exc.value)


def test_parse_non_integer_position_raises():
    text = "ip,site,rack,row,position\n10.0.0.1,s,r,0,left\n"
    with pytest.raises(sm.LayoutError) as exc:
        sm.parse_layout_csv(text)
    assert "position" in str(exc.value)


def test_parse_negative_row_or_position_raises():
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("ip,site,rack,row,position\n10.0.0.1,s,r,-1,0\n")
    with pytest.raises(sm.LayoutError):
        sm.parse_layout_csv("ip,site,rack,row,position\n10.0.0.1,s,r,0,-1\n")


def test_parse_duplicate_slot_raises():
    text = (
        "ip,site,rack,row,position\n"
        "10.0.0.1,s,r,0,0\n"
        "10.0.0.2,s,r,0,0\n"   # same physical slot
    )
    with pytest.raises(sm.LayoutError) as exc:
        sm.parse_layout_csv(text)
    assert "duplicate slot" in str(exc.value)


def test_parse_duplicate_ip_raises():
    text = (
        "ip,site,rack,row,position\n"
        "10.0.0.1,s,r,0,0\n"
        "10.0.0.1,s,r,0,1\n"   # same ip, different slot
    )
    with pytest.raises(sm.LayoutError) as exc:
        sm.parse_layout_csv(text)
    assert "duplicate ip" in str(exc.value)


def test_parse_file_bom_tolerant(tmp_path):
    f = tmp_path / "layout.csv"
    f.write_text(GOOD_CSV, encoding="utf-8-sig")
    placements = sm.parse_layout_file(str(f))
    assert len(placements) == 4


# ---------------------------------------------------------------------------
# Hot / cold classification thresholds
# ---------------------------------------------------------------------------

def test_classify_band_edges_default_thresholds():
    t = sm.HeatThresholds()  # 45 / 60 / 75 / 85
    assert t.classify(None) == "offline"
    assert t.classify(20.0) == "cold"
    assert t.classify(44.9) == "cold"
    assert t.classify(45.0) == "cool"      # cold ceiling is exclusive
    assert t.classify(59.9) == "cool"
    assert t.classify(60.0) == "warm"
    assert t.classify(74.9) == "warm"
    assert t.classify(75.0) == "hot"
    assert t.classify(84.9) == "hot"
    assert t.classify(85.0) == "crit"
    assert t.classify(120.0) == "crit"


def test_classify_custom_thresholds():
    t = sm.HeatThresholds(cold_c=30, warm_c=40, hot_c=50, crit_c=60)
    assert t.classify(29) == "cold"
    assert t.classify(35) == "cool"
    assert t.classify(45) == "warm"
    assert t.classify(55) == "hot"
    assert t.classify(65) == "crit"


def test_thresholds_must_be_strictly_increasing():
    with pytest.raises(ValueError):
        sm.HeatThresholds(cold_c=60, warm_c=60, hot_c=75, crit_c=85)  # equal
    with pytest.raises(ValueError):
        sm.HeatThresholds(cold_c=80, warm_c=60, hot_c=75, crit_c=85)  # decreasing


def test_heat_style_has_entry_for_every_class():
    for klass in sm.HEAT_CLASSES:
        style, bg, fg, label = sm.heat_style(klass)
        assert style and bg.startswith("#") and fg.startswith("#") and label


# ---------------------------------------------------------------------------
# Telemetry join + grid layout
# ---------------------------------------------------------------------------

def test_telemetry_join_max_temp_and_hashrate():
    placements = sm.parse_layout_csv(GOOD_CSV)
    telemetry = {
        "192.168.1.10": {"temps": [50.0, 70.0, 62.0], "hashrate_ghs": 100000.0},
        "192.168.1.11": {"temp_c": 90.0, "hashrate_ghs": 95000.0},
        # .12 missing -> offline; .20 scalar 'temp'
        "192.168.1.20": {"temp": 30.0, "hashrate_ghs": 50.0},
    }
    site = sm.build_sitemap(placements, telemetry)
    by_ip = {p.ip: p for p in site.placements}

    assert by_ip["192.168.1.10"].temp_c == 70.0          # max of the list
    assert by_ip["192.168.1.10"].heat_class == "warm"
    assert by_ip["192.168.1.10"].online is True

    assert by_ip["192.168.1.11"].temp_c == 90.0
    assert by_ip["192.168.1.11"].heat_class == "crit"

    assert by_ip["192.168.1.12"].online is False          # no telemetry
    assert by_ip["192.168.1.12"].heat_class == "offline"
    assert by_ip["192.168.1.12"].temp_c is None

    assert by_ip["192.168.1.20"].temp_c == 30.0
    assert by_ip["192.168.1.20"].heat_class == "cold"


def test_telemetry_join_handles_garbage_values_gracefully():
    placements = sm.parse_layout_csv("ip,site,rack,row,position\n10.0.0.1,s,r,0,0\n")
    site = sm.build_sitemap(placements, {"10.0.0.1": {"temps": ["nan-ish", None], "hashrate_ghs": "bad"}})
    p = site.placements[0]
    # Online (telemetry present) but no usable temp -> classified offline.
    assert p.online is True
    assert p.temp_c is None
    assert p.hashrate_ghs is None
    assert p.heat_class == "offline"


def test_grid_layout_dense_and_sparse():
    text = (
        "ip,site,rack,row,position\n"
        "10.0.0.1,s,r1,0,0\n"
        "10.0.0.2,s,r1,0,2\n"   # gap at position 1
        "10.0.0.3,s,r1,2,0\n"   # gap at row 1
    )
    site = sm.build_sitemap(sm.parse_layout_csv(text), {})
    assert len(site.racks) == 1
    rack = site.racks[0]
    assert rack.rows == 3 and rack.positions == 3
    assert rack.cell(0, 0).ip == "10.0.0.1"
    assert rack.cell(0, 1) is None          # gap
    assert rack.cell(0, 2).ip == "10.0.0.2"
    assert rack.cell(1, 0) is None          # empty row
    assert rack.cell(2, 0).ip == "10.0.0.3"
    # out of bounds is None, not an error
    assert rack.cell(9, 9) is None
    assert rack.cell(-1, 0) is None


def test_racks_grouped_by_site_and_rack_with_natural_order():
    text = (
        "ip,site,rack,row,position\n"
        "10.0.0.1,laval,rack10,0,0\n"
        "10.0.0.2,laval,rack2,0,0\n"
        "10.0.0.3,laval,rack1,0,0\n"
        "10.0.0.4,montreal,rack1,0,0\n"
    )
    site = sm.build_sitemap(sm.parse_layout_csv(text), {})
    keys = [(r.site, r.rack) for r in site.racks]
    # natural order: rack1 < rack2 < rack10 within laval; laval < montreal
    assert keys == [
        ("laval", "rack1"),
        ("laval", "rack2"),
        ("laval", "rack10"),
        ("montreal", "rack1"),
    ]
    assert site.sites == ["laval", "montreal"]


def test_rack_aggregates_online_hottest_and_hashrate():
    text = (
        "ip,site,rack,row,position\n"
        "10.0.0.1,s,r,0,0\n"
        "10.0.0.2,s,r,0,1\n"
        "10.0.0.3,s,r,0,2\n"
    )
    telemetry = {
        "10.0.0.1": {"temps": [55.0], "hashrate_ghs": 1000.0},
        "10.0.0.2": {"temps": [88.0], "hashrate_ghs": 2000.0},
        # .3 offline
    }
    site = sm.build_sitemap(sm.parse_layout_csv(text), telemetry)
    rack = site.racks[0]
    assert rack.online_count == 2
    assert rack.hottest.ip == "10.0.0.2"
    assert rack.total_hashrate_ghs == 3000.0


def test_sitemap_to_dict_class_counts_and_structure():
    placements = sm.parse_layout_csv(GOOD_CSV)
    telemetry = {
        "192.168.1.10": {"temps": [70.0]},   # warm
        "192.168.1.11": {"temps": [90.0]},   # crit
        # .12 offline, .20 offline
    }
    d = sm.build_sitemap(placements, telemetry).to_dict()
    assert d["miner_count"] == 4
    assert d["online_count"] == 2
    assert d["class_counts"]["warm"] == 1
    assert d["class_counts"]["crit"] == 1
    assert d["class_counts"]["offline"] == 2
    assert d["rack_count"] == 2
    assert set(d["sites"]) == {"laval"}
    assert "thresholds" in d


def test_load_sitemap_uses_injected_telemetry_fn():
    captured = {}

    def fake_fn(ips):
        captured["ips"] = list(ips)
        return {ips[0]: {"temps": [80.0]}}

    site = sm.load_sitemap(GOOD_CSV, telemetry_fn=fake_fn)
    assert captured["ips"][0] == "192.168.1.10"
    assert site.placements[0].heat_class == "hot"  # 80C in default bands


def test_load_sitemap_none_fn_is_structure_only():
    site = sm.load_sitemap(GOOD_CSV, telemetry_fn=None)
    assert all(not p.online for p in site.placements)
    assert all(p.heat_class == "offline" for p in site.placements)


# ---------------------------------------------------------------------------
# HTML export structure
# ---------------------------------------------------------------------------

def test_html_export_is_self_contained_and_structured():
    placements = sm.parse_layout_csv(GOOD_CSV)
    telemetry = {
        "192.168.1.10": {"temps": [70.0], "hashrate_ghs": 100000.0},
        "192.168.1.11": {"temps": [90.0], "hashrate_ghs": 95000.0},
    }
    site = sm.build_sitemap(placements, telemetry)
    doc = sm.render_html(site, title="Test Facility")

    assert doc.startswith("<!DOCTYPE html>")
    assert doc.rstrip().endswith("</html>")
    assert "<title>Test Facility</title>" in doc
    # Self-contained: inline CSS present, no external asset references.
    assert "<style>" in doc
    assert "http://" not in doc and "https://" not in doc
    assert "<script" not in doc.lower()
    assert "<link" not in doc.lower()
    # Grid + heat cells rendered.
    assert 'class="grid"' in doc
    assert "192.168.1.10" in doc
    assert "rack1" in doc
    # Hottest miner surfaced in the rack meta.
    assert "hottest" in doc
    # Legend chips for each class with counts.
    assert "CRIT" in doc and "WARM" in doc


def test_html_export_escapes_user_supplied_strings(tmp_path):
    text = "ip,site,rack,row,position\n10.0.0.1,<b>evil</b>,r&1,0,0\n"
    site = sm.build_sitemap(sm.parse_layout_csv(text), {})
    doc = sm.render_html(site, title="<x>")
    assert "<b>evil</b>" not in doc          # escaped
    assert "&lt;b&gt;evil&lt;/b&gt;" in doc
    assert "r&amp;1" in doc
    assert "<title>&lt;x&gt;</title>" in doc


def test_export_html_writes_file(tmp_path):
    site = sm.build_sitemap(sm.parse_layout_csv(GOOD_CSV), {})
    out = tmp_path / "map.html"
    returned = sm.export_html(site, str(out))
    assert returned == str(out)
    assert out.exists()
    content = out.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")


def test_render_sitemap_terminal_does_not_raise():
    from rich.console import Console
    site = sm.build_sitemap(
        sm.parse_layout_csv(GOOD_CSV),
        {"192.168.1.10": {"temps": [70.0]}},
    )
    # Render to a string buffer; just assert it produces output without error.
    console = Console(file=__import__("io").StringIO(), width=120)
    sm.render_sitemap(site, console)
    out = console.file.getvalue()
    assert "Site Map" in out
    assert "rack1" in out


# ---------------------------------------------------------------------------
# CLI command — register + run (telemetry poll monkeypatched, no network)
# ---------------------------------------------------------------------------

def _make_render_args(**overrides):
    ns = argparse.Namespace(
        sitemap_cmd="render",
        csv=None,
        html=None,
        no_telemetry=True,
        title="DCENT Site Map",
        cold_c=None, warm_c=None, hot_c=None, crit_c=None,
        timeout=3.0, concurrency=16,
        output_format="table",
        password=None,
    )
    for k, v in overrides.items():
        setattr(ns, k, v)
    return ns


def test_cli_register_adds_sitemap_parser():
    from dcent_toolbox.cli.commands import sitemap as cmd
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    cmd.register(subparsers)
    assert "sitemap" in subparsers.choices


def test_cli_run_missing_csv_errors_cleanly(capsys):
    from dcent_toolbox.cli.commands import sitemap as cmd
    cmd.run(_make_render_args(csv=None))
    out = capsys.readouterr().out
    assert "requires --csv" in out


def test_cli_run_csv_not_found(capsys):
    from dcent_toolbox.cli.commands import sitemap as cmd
    cmd.run(_make_render_args(csv="does-not-exist-xyz.csv", no_telemetry=True))
    out = capsys.readouterr().out
    assert "not found" in out


def test_cli_run_invalid_csv(tmp_path, capsys):
    from dcent_toolbox.cli.commands import sitemap as cmd
    f = tmp_path / "bad.csv"
    f.write_text("ip,site,rack\n10.0.0.1,s,r\n", encoding="utf-8")  # missing cols
    cmd.run(_make_render_args(csv=str(f)))
    out = capsys.readouterr().out
    assert "invalid layout CSV" in out


def test_cli_run_structure_only_table(tmp_path, capsys, monkeypatch):
    from dcent_toolbox.cli.commands import sitemap as cmd

    # Guard: --no-telemetry must NOT call the live poll at all.
    def boom(*a, **k):
        raise AssertionError("live telemetry poll must not run with --no-telemetry")
    monkeypatch.setattr(cmd, "_live_telemetry", boom)

    f = tmp_path / "layout.csv"
    f.write_text(GOOD_CSV, encoding="utf-8")
    cmd.run(_make_render_args(csv=str(f), no_telemetry=True))
    out = capsys.readouterr().out
    assert "Site Map" in out


def test_cli_run_json_with_mock_telemetry(tmp_path, capsys, monkeypatch):
    import json as _json
    from dcent_toolbox.cli.commands import sitemap as cmd

    monkeypatch.setattr(
        cmd, "_live_telemetry",
        lambda ips, **k: {"192.168.1.10": {"temps": [88.0], "hashrate_ghs": 100000.0}},
    )
    f = tmp_path / "layout.csv"
    f.write_text(GOOD_CSV, encoding="utf-8")
    cmd.run(_make_render_args(csv=str(f), no_telemetry=False, output_format="json"))
    out = capsys.readouterr().out
    data = _json.loads(out)
    assert data["miner_count"] == 4
    assert data["online_count"] == 1
    assert data["class_counts"]["crit"] == 1


def test_cli_run_writes_html(tmp_path, capsys, monkeypatch):
    from dcent_toolbox.cli.commands import sitemap as cmd
    monkeypatch.setattr(cmd, "_live_telemetry", lambda ips, **k: {})

    f = tmp_path / "layout.csv"
    f.write_text(GOOD_CSV, encoding="utf-8")
    html_out = tmp_path / "out.html"
    cmd.run(_make_render_args(csv=str(f), no_telemetry=False, html=str(html_out)))
    assert html_out.exists()
    content = html_out.read_text(encoding="utf-8")
    assert content.startswith("<!DOCTYPE html>")
    out = capsys.readouterr().out
    assert "HTML site map written" in out


def test_cli_run_csv_output_format(tmp_path, capsys):
    from dcent_toolbox.cli.commands import sitemap as cmd
    f = tmp_path / "layout.csv"
    f.write_text(GOOD_CSV, encoding="utf-8")
    cmd.run(_make_render_args(csv=str(f), no_telemetry=True, output_format="csv"))
    out = capsys.readouterr().out
    assert "ip,site,rack,row,position" in out
    assert "192.168.1.10,laval,rack1,0,0" in out
