"""Tests for `dcent ota` CLI command structured output.

These tests cover the JSON/CSV output paths added to `run_check` so that
`dcent ota check --output-format json|csv` returns machine-readable rows
instead of leaking text-only console output for automation consumers.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import ota
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


def test_ota_check_row_success_includes_target_observed_proof_scope():
    miner = Miner(ip="192.168.1.50")
    result = BatchResult(
        miner=miner,
        success=True,
        message="v2.4.0 - BM1370 [dcentaxe-gt]",
        data={
            "version": "2.4.0",
            "device_model": "BM1370",
            "board_target": "dcentaxe-gt",
            "hostname": "",
            "source": "update_metadata",
            "proof_scope": "target_observed",
        },
    )

    row = ota._ota_check_row(result)

    assert row == {
        "ip": "192.168.1.50",
        "success": True,
        "version": "2.4.0",
        "device_model": "BM1370",
        "board_target": "dcentaxe-gt",
        "hostname": "",
        "source": "update_metadata",
        "proof_scope": "target_observed",
        "detail": "v2.4.0 - BM1370 [dcentaxe-gt]",
    }


def test_ota_check_row_failure_falls_back_to_target_unreachable():
    miner = Miner(ip="192.168.1.99")
    result = BatchResult(
        miner=miner,
        success=False,
        error="HTTP not reachable",
        data={"proof_scope": "target_unreachable", "source": ""},
    )

    row = ota._ota_check_row(result)

    assert row["success"] is False
    assert row["proof_scope"] == "target_unreachable"
    assert row["detail"] == "HTTP not reachable"
    # Missing fields default to empty strings, not None — keeps CSV happy.
    assert row["version"] == ""
    assert row["device_model"] == ""
    assert row["board_target"] == ""


def test_ota_check_row_synthesizes_proof_scope_from_success_when_missing():
    """If a result lacks an explicit proof_scope, derive from success."""
    miner = Miner(ip="192.168.1.51")
    success_no_scope = BatchResult(miner=miner, success=True, data={"version": "1.0"})
    failure_no_scope = BatchResult(miner=miner, success=False, error="boom", data={})

    assert ota._ota_check_row(success_no_scope)["proof_scope"] == "target_observed"
    assert ota._ota_check_row(failure_no_scope)["proof_scope"] == "target_unreachable"


def test_ota_check_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(ota, "get_targets", lambda args: [])
    args = argparse.Namespace(output_format="json")

    ota.run_check(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload == {"results": []}


def test_ota_check_no_targets_emits_csv_header_only(capsys, monkeypatch):
    monkeypatch.setattr(ota, "get_targets", lambda args: [])
    args = argparse.Namespace(output_format="csv")

    ota.run_check(args)

    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "ip" in lines[0]
    assert "proof_scope" in lines[0]


def test_ota_check_emits_structured_json_rows_for_mixed_results(capsys, monkeypatch):
    """Live API path: one reachable BitAxe, one unreachable miner, one missing metadata."""
    miners = [
        Miner(ip="192.168.1.50"),
        Miner(ip="192.168.1.51"),
        Miner(ip="192.168.1.52"),
    ]

    async def fake_check_port(ip: str, port: int, timeout: float = 3.0):
        return ip != "192.168.1.51"  # .51 is "unreachable"

    metadata_responses = {
        "http://192.168.1.50/api/system/update/metadata": {
            "currentVersion": "2.4.0",
            "deviceModel": "BM1370",
            "boardTarget": "dcentaxe-gt",
        },
        "http://192.168.1.52/api/system/update/metadata": None,
        "http://192.168.1.52/api/system/info": {
            "version": "1.0.4",
            "ASICModel": "BM1397",
            "hostname": "bitaxe-old",
        },
    }

    async def fake_http_get_json(url: str, **kwargs: Any):
        return metadata_responses.get(url)

    monkeypatch.setattr(ota, "get_targets", lambda args: miners)
    monkeypatch.setattr(ota, "check_port", fake_check_port)
    monkeypatch.setattr(
        "dcent_toolbox.transport.http.http_get_json",
        fake_http_get_json,
    )

    args = argparse.Namespace(output_format="json", concurrency=3)
    ota.run_check(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "results" in payload
    by_ip = {row["ip"]: row for row in payload["results"]}
    assert set(by_ip) == {"192.168.1.50", "192.168.1.51", "192.168.1.52"}

    reachable = by_ip["192.168.1.50"]
    assert reachable["success"] is True
    assert reachable["version"] == "2.4.0"
    assert reachable["device_model"] == "BM1370"
    assert reachable["board_target"] == "dcentaxe-gt"
    assert reachable["source"] == "update_metadata"
    assert reachable["proof_scope"] == "target_observed"

    unreachable = by_ip["192.168.1.51"]
    assert unreachable["success"] is False
    assert unreachable["proof_scope"] == "target_unreachable"
    # Don't fabricate version/model/board for an unreachable miner — empty strings.
    assert unreachable["version"] == ""
    assert unreachable["device_model"] == ""
    assert unreachable["board_target"] == ""

    legacy = by_ip["192.168.1.52"]
    assert legacy["success"] is True
    assert legacy["version"] == "1.0.4"
    assert legacy["device_model"] == "BM1397"
    assert legacy["hostname"] == "bitaxe-old"
    assert legacy["source"] == "system_info"
    assert legacy["proof_scope"] == "target_observed"
    assert legacy["board_target"] == ""


def test_ota_check_emits_csv_rows_for_reachable_target(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.50")

    async def fake_check_port(ip: str, port: int, timeout: float = 3.0):
        return True

    async def fake_http_get_json(url: str, **kwargs: Any):
        if url.endswith("/update/metadata"):
            return {
                "currentVersion": "2.4.0",
                "deviceModel": "BM1370",
                "boardTarget": "dcentaxe-gt",
            }
        return None

    monkeypatch.setattr(ota, "get_targets", lambda args: [miner])
    monkeypatch.setattr(ota, "check_port", fake_check_port)
    monkeypatch.setattr(
        "dcent_toolbox.transport.http.http_get_json",
        fake_http_get_json,
    )

    args = argparse.Namespace(output_format="csv", concurrency=1)
    ota.run_check(args)

    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 2
    reader = csv.DictReader(io.StringIO(out))
    rows = list(reader)
    assert len(rows) == 1
    row = rows[0]
    assert row["ip"] == "192.168.1.50"
    assert row["success"] == "True"
    assert row["version"] == "2.4.0"
    assert row["device_model"] == "BM1370"
    assert row["board_target"] == "dcentaxe-gt"
    assert row["proof_scope"] == "target_observed"
