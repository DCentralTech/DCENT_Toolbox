# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""W-WM2 tests — Whatsminer firmware source-dialect classifier + playbook.

Honesty contract under test: structural classification never claims
authenticity or install authority; the playbook never claims a live-unit
dialect or an executable install; the CSV join fails closed on drift.
"""

from __future__ import annotations

import argparse
import json
import struct

import pytest

from dcent_toolbox.cli.commands import whatsminer_dialect as cli
from dcent_toolbox.core.whatsminer_source_dialect import (
    CSV_RELATIVE,
    DIALECT_ASICDIP_FAT_MIXED,
    DIALECT_CHIPSENIMA_SD,
    DIALECT_IMAGEWTY_SD,
    DIALECT_RAR_KIT,
    DIALECT_STOCK_GEN1,
    DIALECT_STOCK_GEN2A,
    DIALECT_STOCK_GEN2B,
    DIALECT_UNKNOWN,
    PINNED_CSV_MODEL_COUNT,
    WhatsminerDialectError,
    _PINNED_ARTIFACTS,
    _classify_head,
    build_whatsminer_model_playbook,
    classify_whatsminer_firmware,
    load_whatsminer_model_specs,
)
from dcent_toolbox.core.whatsminer_install_avenues import (
    build_whatsminer_install_avenues,
)
from dcent_toolbox.parsers import microbt_container


# ----- synthetic heads --------------------------------------------------------

def _gen1_head(build_unix: int = 1_600_000_000) -> bytes:
    head = bytearray(64)
    head[0:4] = microbt_container.MAGIC_GEN1
    struct.pack_into("<I", head, 0x04, build_unix)
    struct.pack_into("<I", head, 0x08, 4096)
    return bytes(head)


def _gen2_family_head(entry_count: int, struct_version: int = 0x30) -> bytes:
    head = bytearray(0x40)
    head[0:4] = microbt_container.MAGIC_GEN2
    struct.pack_into("<I", head, 0x08, 1_700_000_000)
    struct.pack_into("<I", head, 0x10, 4096)
    struct.pack_into("<I", head, 0x14, entry_count)
    struct.pack_into("<I", head, 0x18, struct_version)
    return bytes(head)


def _pad(magic: bytes) -> bytes:
    return magic + b"\x00" * 64


def _write(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return path


# ----- file classification ----------------------------------------------------

def test_gen1_classified_fully_readable(tmp_path):
    report = classify_whatsminer_firmware(_write(tmp_path, "wm2019.bin", _gen1_head()))
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_STOCK_GEN1
    assert payload["parser_generation"] == "gen1"
    assert payload["source_attribution"] == "microbt-stock"
    assert "XOR-0x78" in payload["readability"]
    assert "bt1000" in payload["install_lane"] and "cb-h6os" in payload["install_lane"]
    assert payload["attribution_state"] == "structural"
    assert payload["build_unix"] == 1_600_000_000


def test_gen2a_classified_3soc(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "wm2022.bin", _gen2_family_head(3))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_STOCK_GEN2A
    assert payload["parser_generation"] == "gen2_fat"
    assert payload["entry_count"] == 3
    assert "key unrecovered" in payload["readability"]


def test_gen2b_classified_single_soc_ab_feeds_api_lane(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "wm2025.bin", _gen2_family_head(4))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_STOCK_GEN2B
    assert payload["parser_generation"] == "gen3_single_soc"
    assert payload["entry_count"] == 4
    assert "api-update-firmware" in payload["install_lane"]
    assert "eFuse" in payload["readability"]


def test_asicdip_fat_mixed_classified_incumbent(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "allmodels.bin", _gen2_family_head(7, struct_version=0x30))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_ASICDIP_FAT_MIXED
    assert payload["parser_generation"] == "gen3_fat_mixed"
    assert payload["source_attribution"] == "incumbent-third-party-asicdip"
    assert "source-asicdip" in payload["install_lane"]
    assert payload["struct_version"] == "0x00000030"


def test_chipsenima_sd_classified(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "burn.ima", _pad(b"CHIPSENIMA_v1.0\x00"))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_CHIPSENIMA_SD
    assert "LUKS" in payload["readability"]
    assert "sd-chipsenima" in payload["install_lane"]


def test_imagewty_sd_classified_shared_format_attribution(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "h616.img", _pad(b"IMAGEWTY"))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_IMAGEWTY_SD
    assert "pinned hash only" in payload["source_attribution"]
    assert "sd-imagewty" in payload["install_lane"]


def test_rar_kit_classified_not_parsed(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "kit.rar", _pad(b"Rar!\x1a\x07\x01\x00"))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_RAR_KIT
    assert "no RAR reader" in payload["readability"]


def test_unknown_bytes_classified_unattributed(tmp_path):
    report = classify_whatsminer_firmware(_write(tmp_path, "blob.bin", b"\x00" * 64))
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_UNKNOWN
    assert payload["attribution_state"] == "unattributed"
    assert payload["install_lane"] == ""


def test_stock_family_unheld_entry_count_keeps_evidence(tmp_path):
    report = classify_whatsminer_firmware(
        _write(tmp_path, "odd.bin", _gen2_family_head(5))
    )
    payload = report.to_dict()
    assert payload["dialect"] == DIALECT_UNKNOWN
    assert payload["magic_family"] == "microbt-stock-outer"
    assert payload["entry_count"] == 5


def test_dispatch_lockstep_with_shipped_parser():
    """The classifier's generation mapping must equal identify()."""
    heads = {
        "gen1": _gen1_head(),
        "gen2a": _gen2_family_head(3),
        "gen2b": _gen2_family_head(4),
        "asicdip": _gen2_family_head(7, struct_version=0x30),
        "unheld": _gen2_family_head(5),
        "sibling-magics": _pad(b"IMAGEWTY"),
    }
    for name, head in heads.items():
        verdict = _classify_head(head)
        assert verdict["generation"] == microbt_container.identify(head).value, name


def test_file_report_honesty_locks(tmp_path):
    payload = classify_whatsminer_firmware(
        _write(tmp_path, "wm2025.bin", _gen2_family_head(4))
    ).to_dict()
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"
    assert payload["authorizes_execution"] is False
    assert payload["plan_only"] is True
    assert payload["authenticity_proven"] is False
    assert "container family only" in payload["note"]


def test_missing_file_fails_closed(tmp_path):
    with pytest.raises(WhatsminerDialectError):
        classify_whatsminer_firmware(tmp_path / "does-not-exist.bin")


def test_directory_fails_closed(tmp_path):
    with pytest.raises(WhatsminerDialectError):
        classify_whatsminer_firmware(tmp_path)


def test_pinned_artifact_table_covers_held_corpus():
    assert "f4b64da0ba280d5396c9ad4603ffd9fdd331c5d8aa2dcf6e471a0bedc862ae22" in _PINNED_ARTIFACTS
    assert "f6a0f3f95c90aa20b091172f424a7ba43bf6e0e023b904689e95630b2b18c170" in _PINNED_ARTIFACTS
    for entry in _PINNED_ARTIFACTS.values():
        assert "ASICDip" in entry["label"]


# ----- 191-model playbook -----------------------------------------------------

def _playbook() -> dict:
    return build_whatsminer_model_playbook()


def test_playbook_envelope_locks():
    payload = _playbook()
    assert payload["kind"] == "whatsminer_model_playbook"
    assert payload["device_contact"] == "none"
    assert payload["network_contact"] == "none"
    assert payload["authorizes_execution"] is False
    assert payload["plan_only"] is True
    assert payload["csv_source"] == CSV_RELATIVE
    assert "precedent" in payload["precedent_not_authority"]


def test_playbook_model_count_pin():
    payload = _playbook()
    assert payload["model_count_pin"] == PINNED_CSV_MODEL_COUNT == 191
    assert payload["model_count"] == 191
    assert payload["model_count_matches_pin"] is True


def test_playbook_chip_counts_pin():
    counts = _playbook()["chip_id_counts"]
    assert counts["0x1980"] == 106
    assert counts["0x1978"] == 56
    assert counts["0x1990"] == 21
    assert counts["0x1968"] == 4
    assert counts["0x1973"] == 3
    assert sum(counts.values()) == 191


def test_playbook_unheld_chip_flagged_verbatim():
    payload = _playbook()
    assert payload["unheld_chip_ids"] == ["0x19890"]
    odd = [row for row in payload["rows"] if row["chip_id"] == "0x19890"]
    assert len(odd) == 1
    assert odd[0]["chip_family"] == "unheld"
    assert "kept verbatim" in odd[0]["chip_status"]


def test_playbook_kf1978_is_the_pinned_blocker():
    payload = _playbook()
    kf1978 = [row for row in payload["rows"] if row["chip_id"] == "0x1978"]
    assert len(kf1978) == 56
    for row in kf1978:
        assert "KF1978" in row["chip_family"]
        assert "fails closed" in row["chip_status"]


def test_playbook_rows_honest_board_and_states():
    payload = _playbook()
    lanes = build_whatsminer_install_avenues()
    lane_states = {
        row["lane_id"]: row["state"] for row in lanes["rows"] if row["board"] == "cb6-h616"
    }
    assert payload["cb6_lane_states"]["cb6-h616/sd-chipsenima"]["state"] == (
        lane_states["cb6-h616/sd-chipsenima"]
    )
    for row in payload["rows"]:
        assert row["board_class"] == "cb6-h616"
        assert "era-typed" in row["board_identity_state"]
        assert row["first_install_state"] == lane_states["cb6-h616/sd-chipsenima"]
        assert row["ota_state"] == lane_states["cb6-h616/api-update-firmware"]
        assert row["authorizes_execution"] is False
        assert row["device_contact"] == "none"
        assert row["evidence"]


def test_playbook_live_dialect_never_claimed():
    payload = _playbook()
    assert payload["live_unit_dialect_state"] == "not-typeable-from-api-today"
    assert "indistinguishable" in payload["live_unit_dialect_note"]
    assert "btminer ELF" in payload["live_unit_dialect_note"]


def test_playbook_csv_coverage_note_names_older_families():
    note = _playbook()["csv_coverage_note"]
    assert "M5x/M6x" in note
    assert "H6os" in note and "BT1000" in note


# ----- CSV loader drift behavior ----------------------------------------------

def _mini_repo(tmp_path, csv_text: str):
    docs = tmp_path / "projects/dcentos-whatsminer/docs"
    docs.mkdir(parents=True)
    (docs / "model_specs.csv").write_text(csv_text, encoding="utf-8")
    return tmp_path


_MINI_CSV = (
    "Model,Chip_ID,Baud_Rate,Boards,Chips,Columns,Cool_Temp,Fan_Size_cm\n"
    "M60S_VK10,0x1978,12000000,4,156,3,30,\n"
    "M60VM40,0x19890,12000000,3,82,2,35,\n"
)


def test_loader_header_mismatch_fails_closed(tmp_path):
    bad = "model,chip\nM60,0x1978\n"
    root = _mini_repo(tmp_path, bad)
    with pytest.raises(WhatsminerDialectError):
        load_whatsminer_model_specs(repo_root=root)


def test_loader_malformed_chip_id_fails_closed(tmp_path):
    bad = _MINI_CSV.replace("0x19890", "19890")
    root = _mini_repo(tmp_path, bad)
    with pytest.raises(WhatsminerDialectError):
        load_whatsminer_model_specs(repo_root=root)


def test_playbook_count_drift_is_surfaced_not_fatal(tmp_path):
    payload = build_whatsminer_model_playbook(repo_root=_mini_repo(tmp_path, _MINI_CSV))
    assert payload["model_count"] == 2
    assert payload["model_count_matches_pin"] is False
    assert payload["unheld_chip_ids"] == ["0x19890"]


# ----- CLI --------------------------------------------------------------------

def _args(**overrides):
    namespace = argparse.Namespace()
    namespace.output_format = "json"
    namespace.path = None
    namespace.playbook = False
    namespace.model = ""
    for key, value in overrides.items():
        setattr(namespace, key, value)
    return namespace


def test_cli_file_json_roundtrip(tmp_path, capsys):
    path = _write(tmp_path, "wm2025.bin", _gen2_family_head(4))
    rc = cli.run(_args(path=str(path), output_format="json"))
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dialect"] == DIALECT_STOCK_GEN2B
    assert payload["authorizes_execution"] is False


def test_cli_file_missing_fails_closed(tmp_path, capsys):
    rc = cli.run(_args(path=str(tmp_path / "nope.bin")))
    assert rc == 2
    assert "failed closed" in capsys.readouterr().err


def test_cli_playbook_model_filter(capsys):
    rc = cli.run(_args(playbook=True, model="M54S"))
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["rows"]
    assert all("M54S" in row["model"] for row in payload["rows"])


def test_cli_playbook_filter_no_match_fails_closed(capsys):
    rc = cli.run(_args(playbook=True, model="NOPE-XYZ"))
    assert rc == 2
    assert "no models match" in capsys.readouterr().err


def test_cli_no_mode_fails_closed(capsys):
    rc = cli.run(_args())
    assert rc == 2


def test_cli_conflicting_modes_fail_closed(tmp_path, capsys):
    path = _write(tmp_path, "wm2025.bin", _gen2_family_head(4))
    rc = cli.run(_args(path=str(path), playbook=True))
    assert rc == 2
    assert "choose one mode" in capsys.readouterr().err
