"""W13.D3 — Tests for ``dcent pvt show`` / ``dcent pvt validate``.

All tests are host-safe: ``device_contact: none`` for the local-only
paths (no SSH, no network, no live miner). The single test that
exercises the optional ``--miner-ip`` path mocks ``httpx.get`` so it
never touches the network.
"""

from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.cli.commands import pvt as pvt_cmd
from dcent_toolbox.pvt_data import (
    PVT_ENVELOPES,
    all_skus,
    get_envelope,
    validate,
)


# ---------------------------------------------------------------------------
# Sanity: 15 SKUs registered
# ---------------------------------------------------------------------------


def test_all_15_bhb42xxx_skus_registered():
    skus = set(all_skus())
    expected = {
        "BHB42601", "BHB42603", "BHB42621", "BHB42641",
        "BHB42631", "BHB42632", "BHB42651",
        "BHB42801", "BHB42811", "BHB42821", "BHB42831",
        "BHB42803",
        "BHB42611",
        "BHB42701",
        "BHB42841",
    }
    assert skus == expected
    assert len(PVT_ENVELOPES) == 15


# ---------------------------------------------------------------------------
# pvt show
# ---------------------------------------------------------------------------


def _make_show_args(sku: str, *, miner_ip=None, fmt="json", timeout=10.0) -> argparse.Namespace:
    return argparse.Namespace(
        sku=sku,
        miner_ip=miner_ip,
        timeout=timeout,
        output_format=fmt,
    )


def test_pvt_show_bhb42601_prints_5_freq_volt_pairs(capsys):
    args = _make_show_args("BHB42601", fmt="json")
    pvt_cmd.run_show(args)
    payload = json.loads(capsys.readouterr().out)
    assert payload["device_contact"] == "none"
    assert payload["source"] == "local"
    env = payload["envelope"]
    assert env["name"] == "BHB42601"
    assert len(env["levels"]) == 5
    # Top tier = 545 MHz / 1320 mV (matches Rust BHB42601_FREQ_VOLT_TABLE).
    assert env["levels"][0] == [545, 1320]
    assert env["levels"][-1] == [465, 1380]


def test_pvt_show_bhb42803_marks_voltage_fixed(capsys):
    args = _make_show_args("BHB42803", fmt="json")
    pvt_cmd.run_show(args)
    payload = json.loads(capsys.readouterr().out)
    env = payload["envelope"]
    assert env["voltage_fixed"] is True
    assert env["volt_min"] == env["volt_max"] == 1530
    # BHB42803 is the only 3-chain SKU; 84 ASICs/chain.
    assert env["chain_count"] == 3
    assert env["asics_per_chain"] == 84
    assert env["requires_apw12_plus"] is None
    # Every level row holds 1530 mV.
    for freq, volt in env["levels"]:
        assert volt == 1530


def test_identity_only_bhb427_bhb428_rows_keep_psu_binding_unresolved():
    for sku in (
        "BHB42701",
        "BHB42801",
        "BHB42803",
        "BHB42811",
        "BHB42821",
        "BHB42831",
        "BHB42841",
    ):
        assert get_envelope(sku).requires_apw12_plus is None


def test_pvt_show_table_labels_unresolved_psu_binding_as_blocked(capsys):
    pvt_cmd.run_show(_make_show_args("BHB42801", fmt="table"))
    rendered = capsys.readouterr().out
    assert "unresolved (install blocked)" in rendered
    assert "yes (exact binding)" not in rendered
    assert "no (exact binding)" not in rendered


def test_pvt_show_unknown_sku_returns_default_bhb42601(capsys):
    args = _make_show_args("BHB99999", fmt="json")
    pvt_cmd.run_show(args)
    payload = json.loads(capsys.readouterr().out)
    # Source is still "local" but envelope is the BHB42601 fallback.
    env = payload["envelope"]
    assert env["name"] == "BHB42601"
    assert payload.get("fallback_note"), "expected fallback_note for unknown SKU"
    # Fallback envelope has the standard family shape.
    assert env["chain_count"] == 4
    assert env["asics_per_chain"] == 126


def test_pvt_show_handles_subtype_prefix(capsys):
    """``CVCtrl_BHB42601`` should resolve to the BHB42601 envelope."""
    args = _make_show_args("CVCtrl_BHB42601", fmt="json")
    pvt_cmd.run_show(args)
    payload = json.loads(capsys.readouterr().out)
    assert payload["envelope"]["name"] == "BHB42601"
    # Stripped prefix means no fallback note (recognised SKU).
    assert "fallback_note" not in payload


def test_pvt_show_with_miner_ip_uses_get_only_contact(monkeypatch, capsys):
    """``--miner-ip`` swap to ``device_contact: get_only`` and uses HTTP."""
    captured_url = {}

    class _MockResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "envelope": {
                    "name": "BHB42801",
                    "freq_min": 615,
                    "freq_max": 675,
                    "volt_min": 1530,
                    "volt_max": 1600,
                    "voltage_fixed": False,
                    "mix_levels_supported": False,
                    "requires_apw12_plus": True,
                    "inverted_curve": False,
                    "chain_count": 4,
                    "asics_per_chain": 88,
                    "grade": True,
                    "levels": [[675, 1530]],
                }
            }

    def fake_get(url, params=None, timeout=None):
        captured_url["url"] = url
        captured_url["params"] = params
        return _MockResp()

    monkeypatch.setattr(pvt_cmd.httpx, "get", fake_get)

    args = _make_show_args("BHB42801", miner_ip="192.168.1.50", fmt="json")
    pvt_cmd.run_show(args)
    payload = json.loads(capsys.readouterr().out)
    assert payload["device_contact"] == "get_only"
    assert payload["source"] == "miner"
    assert captured_url["url"] == "http://192.168.1.50/api/miner/pvt-table"
    assert captured_url["params"] == {"sku": "BHB42801"}


def test_pvt_show_with_miner_ip_falls_back_when_dcentrald_down(monkeypatch, capsys):
    """Connection error falls back to the local mirror — never crashes."""
    import httpx as _httpx

    def fake_get(url, params=None, timeout=None):
        raise _httpx.ConnectError("connection refused")

    monkeypatch.setattr(pvt_cmd.httpx, "get", fake_get)

    args = _make_show_args("BHB42601", miner_ip="10.0.0.99", fmt="json")
    pvt_cmd.run_show(args)
    payload = json.loads(capsys.readouterr().out)
    assert payload["source"] == "local_fallback"
    assert payload["envelope"]["name"] == "BHB42601"


# ---------------------------------------------------------------------------
# pvt validate
# ---------------------------------------------------------------------------


def _make_validate_args(sku: str, freq: int, volt: int, *, fmt="json") -> argparse.Namespace:
    return argparse.Namespace(
        sku=sku,
        freq_mhz=freq,
        volt_mv=volt,
        output_format=fmt,
    )


def test_pvt_validate_inside_envelope_exits_zero(capsys):
    args = _make_validate_args("BHB42601", 525, 1330)
    with pytest.raises(SystemExit) as exc:
        pvt_cmd.run_validate(args)
    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert payload["freq_ok"] is True
    assert payload["volt_ok"] is True
    assert payload["device_contact"] == "none"


def test_pvt_validate_outside_envelope_exits_nonzero(capsys):
    # Freq below BHB42601's 465 floor.
    args = _make_validate_args("BHB42601", 300, 1330)
    with pytest.raises(SystemExit) as exc:
        pvt_cmd.run_validate(args)
    assert exc.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["freq_ok"] is False
    assert payload["volt_ok"] is True
    assert "outside envelope" in payload["detail"]


def test_pvt_validate_unknown_sku_fails_closed(capsys):
    # S5-3: a mistyped/unknown SKU with a freq+volt that WOULD pass against the
    # BHB42601 fallback (525/1330) must NOT silently PASS — it was never validated
    # against a real envelope (the old code fell back to BHB42601 and printed PASS).
    args = _make_validate_args("BHB42061", 525, 1330)
    with pytest.raises(SystemExit) as exc:
        pvt_cmd.run_validate(args)
    assert exc.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["unknown_sku"] is True
    assert "UNKNOWN SKU" in payload["detail"]


def test_pvt_validate_known_sku_not_flagged_unknown(capsys):
    # A recognised SKU must never be flagged unknown (no false trip).
    args = _make_validate_args("BHB42601", 525, 1330)
    with pytest.raises(SystemExit) as exc:
        pvt_cmd.run_validate(args)
    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["unknown_sku"] is False


def test_validate_fn_unknown_sku_never_passes():
    # Pure-function guard: an unknown SKU can never PASS regardless of the values.
    from dcent_toolbox.pvt_data import validate

    r = validate("NOPE99", 525, 1330)
    assert r.unknown_sku is True
    assert r.passed is False


def test_pvt_validate_bhb42803_only_accepts_1530mv(capsys):
    """BHB42803 is voltage_fixed; only 1530 mV passes."""
    # Inside envelope.
    args_ok = _make_validate_args("BHB42803", 615, 1530)
    with pytest.raises(SystemExit) as exc_ok:
        pvt_cmd.run_validate(args_ok)
    assert exc_ok.value.code == 0
    capsys.readouterr()  # drain

    # Different voltage — even within the broader BHB428xx range — must FAIL.
    args_bad = _make_validate_args("BHB42803", 615, 1545)
    with pytest.raises(SystemExit) as exc_bad:
        pvt_cmd.run_validate(args_bad)
    assert exc_bad.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert payload["volt_ok"] is False
    assert "fixed-V" in payload["detail"]


def test_pvt_validate_both_axes_outside(capsys):
    args = _make_validate_args("BHB42801", 100, 100)
    with pytest.raises(SystemExit) as exc:
        pvt_cmd.run_validate(args)
    assert exc.value.code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["freq_ok"] is False
    assert payload["volt_ok"] is False
    assert "AND" in payload["detail"]


# ---------------------------------------------------------------------------
# Subcommand registration smoke test
# ---------------------------------------------------------------------------


def test_pvt_subcommands_register():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    pvt_cmd.register(sub)
    assert "pvt" in sub.choices
    pvt_parser = sub.choices["pvt"]
    # The "pvt" parent has its own subparsers — fish them out.
    inner_actions = [a for a in pvt_parser._actions if isinstance(a, argparse._SubParsersAction)]
    assert inner_actions, "pvt parent must register subparsers"
    inner_choices = inner_actions[0].choices
    assert "show" in inner_choices
    assert "validate" in inner_choices


# ---------------------------------------------------------------------------
# Underlying validator unit tests (defensive)
# ---------------------------------------------------------------------------


def test_validator_underlying_high_bin_envelope():
    # BHB42801 envelope: 615-675 MHz / 1530-1600 mV.
    assert validate("BHB42801", 645, 1545).passed is True
    assert validate("BHB42801", 700, 1545).passed is False
    assert validate("BHB42801", 645, 1700).passed is False


def test_validator_underlying_inverted_curve_sku_envelope():
    """BHB42841 still uses range-based volt validation; the inverted_curve
    flag is a hint to the autotuner, not a different envelope shape.
    """
    env = get_envelope("BHB42841")
    assert env.inverted_curve is True
    # 410-475 MHz / 1360-1480 mV.
    assert validate("BHB42841", 450, 1400).passed is True
    assert validate("BHB42841", 500, 1400).passed is False
