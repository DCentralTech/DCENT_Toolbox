# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
import hashlib
import inspect
from dataclasses import fields
from decimal import Decimal
from pathlib import Path

import pytest

from dcent_toolbox.parsers import microbt_btminerapi as subject


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
HELD_ROOT = WORKSPACE_ROOT / "research/repos/HashSource/whatsminer_chip_map"
H616_DATA = (
    WORKSPACE_ROOT / "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
    "imagewty_unpacked/32_data.fex"
)
HELD = {
    "m56_api": (
        HELD_ROOT / "meta/M56S_btminerapi.html",
        71_348,
        "31c0c37d1534db26d563b387c9c813ddcfc25d69586216a9d9da68285ad91331",
    ),
    "m56_overview": (
        HELD_ROOT / "meta/M56S_overview.html",
        12_914,
        "f4b2b9db5f96661c4967fca65c928a64e46ee9a14683b4245a7badd5f6570985",
    ),
    "m50_api": (
        HELD_ROOT / "meta/M50S_btminerapi.html",
        46_245,
        "b8ea96aef2977436a122f262c64e07c47204f1ba311abc857e57905c602a212d",
    ),
    "m50_overview": (
        HELD_ROOT / "meta/M50S_overview.html",
        12_912,
        "f82419e7d69c056e9f43988d3d4bfc9947ec462ae6b7fd873485222e0c0cf492",
    ),
    "reference_parser": (
        HELD_ROOT / "src/api.rs",
        7_197,
        "3f8fc0c33967e1f74d2542008ae3cb0c5298bb4b884c253ba17d17873ac00c1b",
    ),
    "h616_data": (
        H616_DATA,
        8_388_608,
        "829a2b192e9a57d43029f77d67dad602b8df2eb60483ad1830d35e5c02e538f4",
    ),
}
M56_PROFILE_OFFSET = 0x1C0000
M56_PROFILE_SIZE = 499
M56_PROFILE_SHA256 = "ba5f11086afbe6b1d06ad1f7a729d1768ae89c28704119a028261400cd0d105e"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _held_bytes(key: str) -> bytes:
    path, expected_size, expected_sha256 = HELD[key]
    if not path.is_file():
        pytest.skip(f"private held evidence corpus is absent: {path}")
    data = path.read_bytes()
    assert len(data) == expected_size
    assert _sha256(data) == expected_sha256
    return data


def _html(text: str) -> bytes:
    return f'<html><textarea id="syslog">{text}</textarea></html>'.encode()


def _slot(slot_id: int = 0, chip_ids=(0,)) -> str:
    lines = [
        f"slot: {slot_id}, freq: 475, temp: 51.7, step: 20",
        "diff: 3, interval: 574/766/606, delay: 0.0000/0.0000%%",
        "nonce valid: 499062957(3186/s), before: 2548388, submit: 0.0, err: 7866, crc: 0, repeat: 365",
    ]
    lines.extend(
        f"C{chip_id} freq:471 vol:319 temp:65 nonce:3136271 err:61 crc:0 "
        f"x:0 / 1 repeat:2 pct:100.5%/102.5%"
        for chip_id in chip_ids
    )
    return "\n".join(lines)


def test_exact_held_receipts_are_present_and_hash_pinned() -> None:
    for key in HELD:
        _held_bytes(key)


def test_missing_private_fixture_skips_for_public_export(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setitem(HELD, "m56_api", (tmp_path / "absent", 1, "0" * 64))
    with pytest.raises(pytest.skip.Exception):
        _held_bytes("m56_api")


def test_held_m56_model_correlated_snapshot_is_strictly_parsed() -> None:
    snapshot = subject.parse_btminerapi_html(_held_bytes("m56_api"))
    assert snapshot.source_size_bytes == 71_348
    assert snapshot.source_sha256 == HELD["m56_api"][2]
    assert snapshot.textarea_size_bytes == 68_609
    assert (
        snapshot.textarea_sha256
        == "b343e55d905def464830b7080b2fb30eda50e6b7bd99d498c626577d720cb67c"
    )
    assert len(snapshot.slots) == 4
    assert snapshot.chip_counts_by_slot == (160, 160, 160, 160)
    assert snapshot.total_chip_count == 640
    assert tuple(slot.slot_id for slot in snapshot.slots) == (0, 1, 2, 3)

    first = snapshot.slots[0]
    assert first.frequency_observation == 475
    assert first.temperature_observation == Decimal("51.7")
    assert first.difficulty_observation == 3
    assert first.interval_observations == (574, 766, 606)
    assert first.delay_observations == (Decimal("0.0000"), Decimal("0.0000"))
    assert first.nonce_valid_count == 499_062_957
    assert first.nonce_rate_per_second == 3_186
    assert first.error_count == 7_866
    assert first.crc_error_count == 0
    chip0 = first.chip_at_exact_position(0)
    assert chip0 is not None
    assert (
        chip0.frequency_observation,
        chip0.raw_vol_observation,
        chip0.temperature_observation,
        chip0.nonce_count,
        chip0.error_count,
        chip0.raw_x_numerator,
        chip0.raw_x_denominator,
        chip0.repeat_count,
        chip0.raw_percentage_1,
        chip0.raw_percentage_2,
    ) == (471, 319, 65, 3_136_271, 61, 0, 1, 2, Decimal("100.5"), Decimal("102.5"))
    last = snapshot.slots[3].chip_at_exact_position(159)
    assert last is not None
    assert (last.frequency_observation, last.nonce_count, last.raw_x_denominator) == (
        485,
        3_163_295,
        0,
    )


def test_held_m56_pages_and_cross_version_profile_are_correlated_not_unit_bound() -> None:
    overview_page = _held_bytes("m56_overview")
    api_page = _held_bytes("m56_api")
    identity = subject.parse_overview_identity_html(overview_page)
    assert identity.source_sha256 == HELD["m56_overview"][2]
    assert identity.model == "WhatsMiner M56S++_VK10"
    assert identity.hardware_info == "M56S++_VK10.H616-CB6V7.P463A-VE1-197809B"
    assert identity.hardware_info_segments == (
        "M56S++_VK10",
        "H616-CB6V7",
        "P463A-VE1-197809B",
    )
    assert identity.firmware_version == "20251121.18.Rel2"
    assert b"<title>WhatsMiner_19fc" in overview_page
    assert b"<title>WhatsMiner_19fc" in api_page
    snapshot = subject.parse_btminerapi_html(api_page)
    assert snapshot.chip_counts_by_slot == (160,) * 4

    data_partition = _held_bytes("h616_data")
    profile = data_partition[M56_PROFILE_OFFSET : M56_PROFILE_OFFSET + M56_PROFILE_SIZE]
    assert _sha256(profile) == M56_PROFILE_SHA256
    assert b"option miner_type 'M56S++VK10'" in profile
    assert b"option chip_id '0x1978'" in profile
    assert b"option board_num    '4'" in profile
    assert b"option chip_num        '160'" in profile
    # The 2024 profile name and 2025 page label correlate at model-family
    # level only. No canonicalization rule or exact-unit binding is asserted.
    assert identity.model.removeprefix("WhatsMiner ") == "M56S++_VK10"
    assert b"M56S++VK10" in profile


def test_held_m50_snapshot_is_distinct_but_not_paired_to_the_overview_unit() -> None:
    overview_page = _held_bytes("m50_overview")
    api_page = _held_bytes("m50_api")
    identity = subject.parse_overview_identity_html(overview_page)
    snapshot = subject.parse_btminerapi_html(api_page)
    assert b"<title>WhatsMiner_057c" in overview_page
    assert b"<title>WhatsMiner_0247" in api_page
    assert identity.model == "WhatsMiner M50S_VH55"
    assert identity.hardware_info == "M50S_VH55.H616-CB6V10.P222B-VE2-196803B"
    assert identity.firmware_version == "20251016.14.Rel2"
    assert snapshot.source_sha256 == HELD["m50_api"][2]
    assert snapshot.textarea_size_bytes == 43_506
    assert (
        snapshot.textarea_sha256
        == "cb09e7482fbe50e2beb850f6da911cf23d0a408057013cde12646b2d271ad17d"
    )
    assert snapshot.chip_counts_by_slot == (135, 135, 135)
    assert snapshot.total_chip_count == 405
    first = snapshot.slots[0].chip_at_exact_position(0)
    last = snapshot.slots[2].chip_at_exact_position(134)
    assert first is not None and last is not None
    assert (first.frequency_observation, first.raw_vol_observation, first.nonce_count) == (
        593,
        330,
        3_640_547,
    )
    assert (last.frequency_observation, last.temperature_observation, last.nonce_count) == (
        581,
        52,
        4_122_092,
    )


def test_unknown_lines_missing_sections_and_ordering_fail_closed() -> None:
    with pytest.raises(subject.BtminerApiParseError, match="unrecognized"):
        subject.parse_btminerapi_html(_html(_slot() + "\nfuture vendor field: 1"))
    with pytest.raises(subject.BtminerApiParseError, match="missing its diff"):
        subject.parse_btminerapi_html(_html("slot: 0, freq: 1, temp: 1.0, step: 1"))
    with pytest.raises(subject.BtminerApiParseError, match="nonce line precedes diff"):
        subject.parse_btminerapi_html(
            _html(
                "slot: 0, freq: 1, temp: 1.0, step: 1\n"
                "nonce valid: 1(1/s), before: 1, submit: 0.0, err: 0, crc: 0, repeat: 0"
            )
        )
    with pytest.raises(subject.BtminerApiParseError, match="chip row precedes nonce"):
        subject.parse_btminerapi_html(
            _html(
                "slot: 0, freq: 1, temp: 1.0, step: 1\n"
                "diff: 1, interval: 1/1/1, delay: 0.0/0.0%%\n"
                "C0 freq:1 vol:1 temp:1 nonce:1 err:0 crc:0 x:0 / 0 repeat:0 pct:1.0%/1.0%"
            )
        )


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"\xff",
        b"<textarea>no marker</textarea>",
        b'<textarea id="syslog">unclosed',
        b'<textarea id="syslog">x</textarea><textarea id="syslog">y</textarea>',
        b'<textarea id="syslog">\x00</textarea>',
    ],
)
def test_malformed_html_fails_closed(data: bytes) -> None:
    with pytest.raises((TypeError, subject.BtminerApiParseError)):
        subject.parse_btminerapi_html(data)


def test_non_textarea_marker_and_non_ascii_decimal_fail_closed() -> None:
    for fake_textarea in (
        f'<div id="syslog">{_slot()}</textarea>'.encode(),
        f'<textarea data-id="syslog">{_slot()}</textarea>'.encode(),
        f'<textarea id="not-syslog" id="syslog">{_slot()}</textarea>'.encode(),
        f'<title><textarea id="syslog">{_slot()}</textarea></title>'.encode(),
        f'<template><textarea id="syslog">{_slot()}</textarea></template>'.encode(),
        f'<noscript><textarea id="syslog">{_slot()}</textarea></noscript>'.encode(),
        (f'<textarea><textarea id="syslog">{_slot()}</textarea></textarea>'.encode()),
        f'<title></template><textarea id="syslog">{_slot()}</textarea></title>'.encode(),
        f'<template></title><textarea id="syslog">{_slot()}</textarea></template>'.encode(),
        f'<head></template><textarea id="syslog">{_slot()}</textarea></head>'.encode(),
        f'<plaintext></plaintext><textarea id="syslog">{_slot()}</textarea>'.encode(),
    ):
        with pytest.raises(subject.BtminerApiParseError, match="textarea element"):
            subject.parse_btminerapi_html(fake_textarea)
    many_false_candidates = b'<textarea data-id="syslog"></textarea>' * 10_000
    with pytest.raises(subject.BtminerApiParseError, match="textarea element"):
        subject.parse_btminerapi_html(many_false_candidates)
    unicode_decimal = _slot().replace("temp: 51.7", "temp: ١.٥")
    with pytest.raises(subject.BtminerApiParseError, match="slot header"):
        subject.parse_btminerapi_html(_html(unicode_decimal))


def test_duplicate_and_noncontiguous_slot_and_board_positions_fail_closed() -> None:
    with pytest.raises(subject.BtminerApiParseError, match="duplicate slot"):
        subject.parse_btminerapi_html(_html(_slot(0) + "\n" + _slot(0)))
    with pytest.raises(subject.BtminerApiParseError, match="slot IDs must be contiguous"):
        subject.parse_btminerapi_html(_html(_slot(1)))
    with pytest.raises(subject.BtminerApiParseError, match="board positions must be contiguous"):
        subject.parse_btminerapi_html(_html(_slot(0, chip_ids=(0, 2))))
    with pytest.raises(subject.BtminerApiParseError, match="board positions must be contiguous"):
        subject.parse_btminerapi_html(_html(_slot(0, chip_ids=(0, 0))))


def test_byte_line_slot_chip_and_numeric_bounds_fail_closed() -> None:
    with pytest.raises(subject.BtminerApiParseError, match="page exceeds fixed byte"):
        subject.parse_btminerapi_html(b"x" * (subject.MAX_HTML_BYTES + 1))
    too_long_line = _slot() + "x" * subject.MAX_LINE_BYTES
    with pytest.raises(subject.BtminerApiParseError, match="line 4 exceeds"):
        subject.parse_btminerapi_html(_html(too_long_line))
    too_many_lines = "x\n" * (subject.MAX_LINES + 1)
    with pytest.raises(subject.BtminerApiParseError, match="line-count"):
        subject.parse_btminerapi_html(_html(too_many_lines))
    too_many_slots = "\n".join(_slot(index) for index in range(subject.MAX_SLOTS + 1))
    with pytest.raises(subject.BtminerApiParseError, match="slot-count"):
        subject.parse_btminerapi_html(_html(too_many_slots))
    too_many_chips = tuple(range(subject.MAX_CHIPS_PER_SLOT + 1))
    with pytest.raises(subject.BtminerApiParseError, match="chip-count"):
        subject.parse_btminerapi_html(_html(_slot(0, too_many_chips)))
    huge = _slot().replace("freq: 475", "freq: " + "9" * 1_000, 1)
    with pytest.raises(subject.BtminerApiParseError):
        subject.parse_btminerapi_html(_html(huge))
    cold = subject.parse_btminerapi_html(_html(_slot().replace("temp:65", "temp:-5")))
    assert cold.slots[0].chips[0].temperature_observation == -5
    too_cold = _slot().replace("temp:65", "temp:-1000001")
    with pytest.raises(subject.BtminerApiParseError, match="chip temperature exceeds"):
        subject.parse_btminerapi_html(_html(too_cold))


def test_overview_requires_exact_unique_bounded_plain_values() -> None:
    valid = (
        b"<table><tr><td>Model</td><td>M</td></tr>"
        b"<tr><td>Hardware Info</td><td>H616.CB6</td></tr>"
        b"<tr><td>Firmware Version</td><td>V</td></tr></table>"
    )
    parsed = subject.parse_overview_identity_html(valid)
    assert parsed.hardware_info_segments == ("H616", "CB6")
    for bad in (
        valid.replace(b"<td>M</td>", b"<td></td>"),
        valid.replace(b"</table>", b"<tr><td>Model</td><td>M2</td></tr></table>"),
        valid.replace(b"H616.CB6", b"H616..CB6"),
        valid.replace(b"<td>M</td>", b"<td><b>M</b></td>"),
        valid.replace(b"<td>M</td>", b"<td>M&#10;X</td>"),
        valid.replace(b"<td>M</td>", b"<td>M&#x202e;TXT</td>"),
        valid.removeprefix(b"<table>").removesuffix(b"</table>"),
        (
            b'<div data-fake="<table><tr><td>Model</td><td>M</td></tr>'
            b"<tr><td>Hardware Info</td><td>H616.CB6</td></tr>"
            b'<tr><td>Firmware Version</td><td>V</td></tr></table>">x</div>'
        ),
        (
            b"<script><tr><td>Model</td><td>M</td></tr>"
            b"<tr><td>Hardware Info</td><td>H616.CB6</td></tr>"
            b"<tr><td>Firmware Version</td><td>V</td></tr></script>"
        ),
        b"<textarea>" + valid + b"</textarea>",
        b"<title>" + valid + b"</title>",
        b"<template>" + valid + b"</template>",
        b"<noscript>" + valid + b"</noscript>",
        b"<textarea/>" + valid,
        b"<title></template>" + valid + b"</title>",
        b"<template></title>" + valid + b"</template>",
        b"<head></template>" + valid + b"</head>",
        b"<plaintext></plaintext>" + valid,
    ):
        with pytest.raises(subject.BtminerApiParseError):
            subject.parse_overview_identity_html(bad)


def test_every_authority_is_false_and_source_has_no_io_surface() -> None:
    snapshot = subject.parse_btminerapi_html(_html(_slot()))
    identity = subject.parse_overview_identity_html(
        b"<table><tr><td>Model</td><td>M</td></tr>"
        b"<tr><td>Hardware Info</td><td>H</td></tr>"
        b"<tr><td>Firmware Version</td><td>V</td></tr></table>"
    )
    for authority in (snapshot.authority, identity.authority):
        assert fields(authority)
        assert all(getattr(authority, descriptor.name) is False for descriptor in fields(authority))

    tree = ast.parse(inspect.getsource(subject))
    imported_roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots == {
        "__future__",
        "dataclasses",
        "decimal",
        "hashlib",
        "html",
        "re",
        "typing",
        "unicodedata",
    }
    forbidden_calls = {
        "connect",
        "create_connection",
        "ioctl",
        "open",
        "popen",
        "read",
        "read_bytes",
        "read_text",
        "recv",
        "run",
        "send",
        "socket",
        "system",
        "write",
        "write_bytes",
        "write_text",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr.lower() not in forbidden_calls
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"open", "exec", "eval", "compile", "__import__"}
