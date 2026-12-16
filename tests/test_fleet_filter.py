"""The fleet filter expression language tests (the ePIC E5 parity lane)."""

from __future__ import annotations

import pytest

from dcent_toolbox.core.fleet_filter import (
    FleetFilterError,
    compile_filter,
    filter_records,
    match_record,
    parse_filter_expression,
)

RECORDS = {
    "a": {
        "telemetry": {"power_watts": 3400, "hashrate_ths": 120.5, "tuning_algorithm": "CT",
                       "last_error": "high temp chip 12"},
        "firmware": {"type": "UMC OS", "version": "1.28.4"},
    },
    "b": {
        "telemetry": {"power_watts": 2200, "hashrate_ths": 88.0, "tuning_algorithm": "PT"},
        "firmware": {"type": "AntMiner Stock"},
    },
    "c": {"firmware": {"type": "UMC OS"}},
}


def test_grammar_shapes_and_refusals():
    term = parse_filter_expression("telemetry.power-watts.gt=3000")
    assert (term.field, term.op, term.value) == ("telemetry.power-watts", "gt", "3000")
    assert parse_filter_expression("telemetry.tuning-algorithm.eq=CT").value == "CT"
    exists = parse_filter_expression("telemetry.last-error.exists")
    assert exists.op == "exists" and exists.value is None
    for bad in ("", "no.operator", "telemetry.power.watts=3000", "telemetry.x.exists=1",
                "telemetry.x.eq", "telemetry.x.bogus=1"):
        with pytest.raises(FleetFilterError):
            parse_filter_expression(bad)


def test_comparisons_numeric_and_text():
    terms = compile_filter(["telemetry.power-watts.gt=3000"])
    assert filter_records(terms, RECORDS) == ["a"]
    assert filter_records(compile_filter(["telemetry.power-watts.lte=2200"]), RECORDS) == ["b"]
    # Numeric comparison never falls into lexicographic ("1000" < "900" trap).
    wide = {"x": {"n": 1000}, "y": {"n": 900}}
    assert filter_records(compile_filter(["n.gt=950"]), wide) == ["x"]


def test_in_contains_glob():
    assert filter_records(compile_filter(["firmware.type.in=UMC OS,AntMiner Stock"]), RECORDS) == ["a", "b", "c"]
    assert filter_records(compile_filter(["telemetry.last-error.contains=chip 12"]), RECORDS) == ["a"]
    assert filter_records(compile_filter(["firmware.version.glob=1.28.*"]), RECORDS) == ["a"]


def test_exists_missing_and_missing_field_is_false():
    assert filter_records(compile_filter(["telemetry.hashrate-ths.exists"]), RECORDS) == ["a", "b"]
    assert filter_records(compile_filter(["telemetry.last-error.missing"]), RECORDS) == ["b", "c"]
    # A comparison on a missing field is false, never an error.
    assert filter_records(compile_filter(["telemetry.hashrate-ths.gt=0"]), RECORDS) == ["a", "b"]


def test_and_composition_and_bounds():
    # AND law: a record missing one term's field is excluded (missing =
    # false, never an error) — 'c' has no telemetry subtree at all.
    both = compile_filter(["firmware.type.eq=UMC OS", "telemetry.power-watts.lt=3000"])
    assert filter_records(both, RECORDS) == []
    both2 = compile_filter(["firmware.type.eq=UMC OS", "telemetry.tuning-algorithm.eq=CT"])
    assert filter_records(both2, RECORDS) == ["a"]
    with pytest.raises(FleetFilterError, match="at most"):
        compile_filter([f"telemetry.power-watts.gt={n}" for n in range(40)])
    with pytest.raises(FleetFilterError, match="characters"):
        parse_filter_expression("telemetry.x.eq=" + "v" * 300)


def test_dash_and_underscore_field_normalization():
    # Expression dashes and record underscores both resolve.
    assert match_record(compile_filter(["telemetry.power_watts.gt=3000"]), RECORDS["a"])
    assert match_record(compile_filter(["telemetry.power-watts.gt=3000"]),
                        {"telemetry": {"power-watts": 3400}})
