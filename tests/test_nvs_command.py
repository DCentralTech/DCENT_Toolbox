"""Tests for `dcent nvs` CLI structured output and proof scope.

Two subcommands. Honest distinctions:

`nvs dump`:
- entries_decoded — flash read AND parsed at least one entry.
- partition_empty — flash read but no entries (corrupt or empty
  partition; DISTINCT from partition_unreadable).
- partition_unreadable — esptool failed (couldn't read flash).
- raw_dumped — `--raw` mode; bytes returned without parsing.
- dry_run_ready — plan only, no USB serial contact.

`nvs read`:
- key_found — key present at least once.
- key_not_found — flash read fine, key just isn't there (DISTINCT
  from partition_unreadable).
- partition_unreadable — esptool failed.
- dry_run_ready — plan only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import nvs


def _dump_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        nvs_action="dump",
        port="COM5",
        offset=0x9000,
        size=0x6000,
        baud=460800,
        raw=False,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _read_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        nvs_action="read",
        port="COM5",
        key="wifi_ssid",
        offset=0x9000,
        size=0x6000,
        baud=460800,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# nvs dump
# ---------------------------------------------------------------------------


def test_run_dump_dry_run_does_not_contact_usb(capsys, monkeypatch):
    def fail_read(*args, **kwargs):
        raise AssertionError("_read_nvs_partition must not run during --dry-run")

    monkeypatch.setattr(nvs, "_read_nvs_partition", fail_read)

    nvs.run_dump(_dump_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["nvs_dump_state"] == "dry_run_ready"
    assert result["proof_scope"] == "not_target_contacted"
    assert result["partition_offset"] == "0x9000"
    assert result["partition_size"] == "0x6000"
    # Caveat about flash-state being moment-of-read.
    assert "moment of read" in result["detail"]


def test_run_dump_partition_unreachable_emits_target_unreachable(capsys, monkeypatch):
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: None)

    with pytest.raises(SystemExit):
        nvs.run_dump(_dump_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["nvs_dump_state"] == "partition_unreadable"
    assert result["proof_scope"] == "target_unreachable"


def test_run_dump_entries_decoded(capsys, monkeypatch):
    fake_data = b"\x00" * 4096

    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: fake_data)
    monkeypatch.setattr(
        nvs, "_parse_nvs_entries",
        lambda data: [
            {"namespace": "wifi", "key": "wifi_ssid", "type": "str", "value": "Foo", "ns_idx": 1},
            {"namespace": "wifi", "key": "wifi_psk", "type": "str", "value": "secret", "ns_idx": 1},
        ],
    )

    nvs.run_dump(_dump_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["nvs_dump_state"] == "entries_decoded"
    assert result["proof_scope"] == "target_observed"
    assert result["entries_count"] == 2
    assert result["raw_bytes_count"] == len(fake_data)
    assert "entries" in result
    assert result["entries"][0]["key"] == "wifi_ssid"


def test_run_dump_partition_empty_distinct_from_unreadable(capsys, monkeypatch):
    """Partition was readable but parsed to zero entries — DISTINCT
    from partition_unreadable (esptool failed). Both have failure
    semantics but require different operator action.
    """
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: b"\x00" * 4096)
    monkeypatch.setattr(nvs, "_parse_nvs_entries", lambda data: [])

    nvs.run_dump(_dump_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["nvs_dump_state"] == "partition_empty"
    # Critical: STILL target_observed — we DID read the flash, the
    # parse just yielded nothing.
    assert result["proof_scope"] == "target_observed"
    assert result["entries_count"] == 0
    assert result["raw_bytes_count"] == 4096


def test_run_dump_raw_mode_emits_raw_dumped_with_lines(capsys, monkeypatch):
    fake_data = b"\x00\x11\x22\x33" * 16

    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: fake_data)
    # Parser must NOT run in raw mode.
    monkeypatch.setattr(nvs, "_parse_nvs_entries", lambda data: pytest.fail("parser should not run in --raw"))

    nvs.run_dump(_dump_args(raw=True))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["nvs_dump_state"] == "raw_dumped"
    assert result["proof_scope"] == "target_observed"
    assert result["raw_bytes_count"] == len(fake_data)
    assert "raw_lines" in result
    assert len(result["raw_lines"]) > 0


def test_run_dump_csv_mode(capsys, monkeypatch):
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: b"\x00" * 4096)
    monkeypatch.setattr(
        nvs, "_parse_nvs_entries",
        lambda data: [{"namespace": "n", "key": "k", "type": "u8", "value": "1", "ns_idx": 1}],
    )

    nvs.run_dump(_dump_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["nvs_dump_state"] == "entries_decoded"
    assert row["proof_scope"] == "target_observed"
    assert row["entries_count"] == "1"


# ---------------------------------------------------------------------------
# nvs read
# ---------------------------------------------------------------------------


def test_run_read_dry_run_does_not_contact_usb(capsys, monkeypatch):
    def fail_read(*args, **kwargs):
        raise AssertionError("_read_nvs_partition must not run during --dry-run")

    monkeypatch.setattr(nvs, "_read_nvs_partition", fail_read)

    nvs.run_read(_read_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["nvs_read_state"] == "dry_run_ready"
    assert result["proof_scope"] == "not_target_contacted"
    assert result["key"] == "wifi_ssid"


def test_run_read_partition_unreachable_emits_target_unreachable(capsys, monkeypatch):
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: None)

    with pytest.raises(SystemExit):
        nvs.run_read(_read_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["nvs_read_state"] == "partition_unreadable"
    assert result["proof_scope"] == "target_unreachable"


def test_run_read_key_found_emits_key_found(capsys, monkeypatch):
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: b"\x00" * 4096)
    monkeypatch.setattr(
        nvs, "_parse_nvs_entries",
        lambda data: [
            {"namespace": "wifi", "key": "wifi_ssid", "type": "str", "value": "Foo", "ns_idx": 1},
            {"namespace": "other", "key": "x", "type": "u8", "value": "1", "ns_idx": 2},
        ],
    )

    nvs.run_read(_read_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["nvs_read_state"] == "key_found"
    assert result["proof_scope"] == "target_observed"
    assert result["key"] == "wifi_ssid"
    assert result["matches_count"] == 1
    assert "matches" in result
    assert result["matches"][0]["value"] == "Foo"


def test_run_read_key_not_found_distinct_from_unreachable(capsys, monkeypatch):
    """Flash read fine but key isn't there — DISTINCT from
    partition_unreadable. Both fail but for different reasons.
    """
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: b"\x00" * 4096)
    monkeypatch.setattr(
        nvs, "_parse_nvs_entries",
        lambda data: [
            {"namespace": "other", "key": "different_key", "type": "str", "value": "x", "ns_idx": 1},
        ],
    )

    with pytest.raises(SystemExit):
        nvs.run_read(_read_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["nvs_read_state"] == "key_not_found"
    # CRITICAL — STILL target_observed (we read the flash; the key
    # just isn't present).
    assert result["proof_scope"] == "target_observed"
    assert result["matches_count"] == 0


def test_run_read_csv_mode(capsys, monkeypatch):
    monkeypatch.setattr(nvs, "_read_nvs_partition", lambda *a, **k: b"\x00" * 4096)
    monkeypatch.setattr(
        nvs, "_parse_nvs_entries",
        lambda data: [{"namespace": "wifi", "key": "wifi_ssid", "type": "str", "value": "Foo", "ns_idx": 1}],
    )

    nvs.run_read(_read_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["nvs_read_state"] == "key_found"
    assert row["proof_scope"] == "target_observed"
    assert row["key"] == "wifi_ssid"
    assert row["matches_count"] == "1"
