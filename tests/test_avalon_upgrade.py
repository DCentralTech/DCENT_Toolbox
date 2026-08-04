# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""AvalonMiner MM3 firmware-upgrade (``ascset|0,upgrade``) desk validation.

The frame codec is validated byte-for-byte against the HashSource ``Canaan_Peek``
Wireshark captures (``Avalon-Upgrade-Wireshark.pcapng`` /
``fms_send_upgrade_file.pcapng``): the header vectors pinned below were decoded
verbatim from real captured frames. No live miner is contacted anywhere in this
module — the transfer loop runs against an injected fake sender, and the backend
OTA op is exercised only in its plan-only (no-contact) mode plus a fully-mocked
socket path.
"""
from __future__ import annotations

import asyncio
import json
import struct

import pytest

from dcent_toolbox.backends import avalon
from dcent_toolbox.backends.avalon import (
    AvalonBackend,
    AvalonVersionInfo,
    UpgradeErrCode,
    UpgradeSendResult,
    aup_header_total_len,
    build_upgrade_frame,
    decode_upgrade_err,
    encode_upgrade,
    parse_avalon_version_fields,
    plan_upgrade_frames,
    resolve_offset_resync,
    run_upgrade_transfer,
    strip_aup_header_for_api,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake

# --- pcap-decoded reference vectors (32-byte header hex) --------------------
# Avalon-Upgrade-Wireshark.pcapng frame 0 & 1:
AVALON_F0 = "021e020000000000079a3c5d59594d4d44446e6e48bc0b000000000014050000"
AVALON_F1 = "021e030000000000079a3c5d59594d4d44446e6e48bc0b001405000014050000"
# fms_send_upgrade_file.pcapng frame 0:
FMS_F0 = "021e02000000000001b17b1a59594d4d44446e6e8d5310000000000014050000"


def _miner() -> Miner:
    return Miner(
        ip="192.168.1.200",
        make=MinerMake.CANAAN,
        firmware=FirmwareType.STOCK_CANAAN,
        ports_open=[4028],
    )


def _hdr_hex(frame: bytes) -> str:
    return frame[: avalon.UPGRADE_HEADER_SIZE].hex()


# ===========================================================================
# Frame builder — byte-for-byte vs the Canaan_Peek pcaps.
# ===========================================================================
def test_avalon_upgrade_frame_matches_avalon_pcap_frame0():
    frame = build_upgrade_frame(
        api_ver=2, cmd_id=2, uid=1_564_252_679, version="YYMMDDnn",
        file_size=769_096, offset=0, payload=b"\x00" * 1300,
    )
    assert _hdr_hex(frame) == AVALON_F0
    assert len(frame) == avalon.UPGRADE_HEADER_SIZE + 1300


def test_avalon_upgrade_frame_matches_avalon_pcap_frame1():
    frame = build_upgrade_frame(
        api_ver=2, cmd_id=3, uid=1_564_252_679, version="YYMMDDnn",
        file_size=769_096, offset=1300, payload=b"\x00" * 1300,
    )
    assert _hdr_hex(frame) == AVALON_F1


def test_avalon_upgrade_frame_matches_fms_pcap_frame0():
    frame = build_upgrade_frame(
        api_ver=2, cmd_id=2, uid=444_313_857, version="YYMMDDnn",
        file_size=1_069_965, offset=0, payload=b"\x00" * 1300,
    )
    assert _hdr_hex(frame) == FMS_F0


def test_avalon_upgrade_frame_field_layout():
    frame = build_upgrade_frame(
        api_ver=2, cmd_id=0x1234, uid=0xAABBCCDD, version="1",
        file_size=0x11223344, offset=0x55667788, payload=b"\xDE\xAD",
    )
    assert frame[0] == 0x02                      # byte0: endian=0, api_ver=2
    assert frame[1] == avalon.UPGRADE_HEADER_LEN_FIELD == 30
    assert struct.unpack_from("<H", frame, 2)[0] == 0x1234  # cmd_id LE
    assert frame[4] == 0                         # sub_cmd
    assert frame[5:8] == b"\x00\x00\x00"         # reserved1
    assert struct.unpack_from("<I", frame, 8)[0] == 0xAABBCCDD  # uid LE
    assert frame[12:20] == b"0000000" + b"1"     # version zfill(8)
    assert struct.unpack_from("<I", frame, 20)[0] == 0x11223344  # file_size LE
    assert struct.unpack_from("<I", frame, 24)[0] == 0x55667788  # offset LE
    assert struct.unpack_from("<H", frame, 28)[0] == 2           # payload_len LE
    assert frame[30:32] == b"\x00\x00"           # reserved2
    assert frame[32:] == b"\xDE\xAD"             # payload


def test_avalon_upgrade_version_truncated_and_zero_padded():
    short = build_upgrade_frame(
        api_ver=1, cmd_id=0, uid=0, version="abc",
        file_size=0, offset=0, payload=b"",
    )
    assert short[12:20] == b"00000abc"
    long = build_upgrade_frame(
        api_ver=1, cmd_id=0, uid=0, version="0123456789",
        file_size=0, offset=0, payload=b"",
    )
    assert long[12:20] == b"01234567"


def test_avalon_upgrade_encode_line_hex_prefixed():
    line = encode_upgrade(
        api_ver=2, cmd_id=2, uid=1_564_252_679, version="YYMMDDnn",
        file_size=769_096, offset=0, payload=b"\xDE\xAD",
    )
    assert line.startswith("ascset|0,upgrade,")
    hexpart = line[len("ascset|0,upgrade,"):]
    # Bytes 0..28 (byte0..offset) are payload-independent → match the pcap
    # vector up to the payload_len field (hex offset 56).
    assert hexpart.startswith(AVALON_F0[:56])
    assert hexpart.endswith("dead")
    assert hexpart == hexpart.lower()


def test_avalon_upgrade_frame_rejects_bad_api_ver_and_oversize():
    with pytest.raises(ValueError):
        build_upgrade_frame(
            api_ver=200, cmd_id=0, uid=0, version="1",
            file_size=0, offset=0, payload=b"",
        )
    with pytest.raises(ValueError):
        build_upgrade_frame(
            api_ver=2, cmd_id=0, uid=0, version="1",
            file_size=0, offset=0, payload=b"\x00" * 65536,
        )


# ===========================================================================
# AUP header strip (UPAPI<2) + total-len parsing.
# ===========================================================================
def _synth_aup(fmt_ver: int, hw: int = 0, sw: int = 0) -> bytes:
    head = b"AUP format".ljust(16, b"\x00") + struct.pack("<I", fmt_ver)
    if fmt_ver == 0:
        body = struct.pack("<I", 0) + b"\x00" * 64 + struct.pack("<I", 0)  # 72
    elif fmt_ver == 1:
        body = (
            struct.pack("<I", 0) + b"\x00" * 128 + struct.pack("<I", 0)
            + b"\x00" * 64 + struct.pack("<I", 0)
        )  # 204
    else:  # v2
        body = (
            struct.pack("<I", 0) + b"\x00" * 64 + struct.pack("<I", 0)
            + struct.pack("<I", hw) + struct.pack("<I", sw)
            + b"\x00" * (32 * (hw + sw)) + struct.pack("<I", 0)
        )
    return head + body


def test_avalon_upgrade_aup_total_len_v0_v1_v2():
    assert aup_header_total_len(_synth_aup(0)) == 92
    assert aup_header_total_len(_synth_aup(1)) == 224
    assert aup_header_total_len(_synth_aup(2, hw=1, sw=1)) == 100 + 32 * 2 + 4
    # Non-AUP buffer → fms-core fallback of 92.
    assert aup_header_total_len(b"not an aup image at all ...") == 92


def test_avalon_upgrade_strip_header_only_when_api_lt_2():
    aup = _synth_aup(0) + b"PAYLOAD"
    assert strip_aup_header_for_api(aup, 1) == b"PAYLOAD"
    assert strip_aup_header_for_api(aup, 0) == b"PAYLOAD"
    # api_ver>=2 keeps the (compatible) header verbatim.
    assert strip_aup_header_for_api(aup, 2) == aup


# ===========================================================================
# Error decoding + offset resync.
# ===========================================================================
def test_avalon_upgrade_decode_err_codes():
    assert decode_upgrade_err("... Err04: offset (0) is not expected (0)") == (
        UpgradeErrCode.UPGRADE_ERR_OFFSET
    )
    assert decode_upgrade_err("foo Err07: hardware") == UpgradeErrCode.UPGRADE_ERR_HARDWARE
    assert decode_upgrade_err("Err99: weird") == UpgradeErrCode.UPGRADE_ERR_UNKNOWN
    assert decode_upgrade_err("no error here") is None
    assert decode_upgrade_err(None) is None


def test_avalon_upgrade_offset_resync_parses_hex_and_rotate_flag():
    # From fms_send_upgrade_file.pcapng: 0x28f14 = 167700 = 129 * 1300.
    assert resolve_offset_resync(
        "Err04: offset (28f14) is not expected (0), uid:444313857"
    ) == (0, True)
    # Non-zero expected → reset without uid rotation, hex-parsed.
    assert resolve_offset_resync(
        "Err04: offset (0) is not expected (14500)"
    ) == (0x14500, False)
    assert resolve_offset_resync("Err05: payload") is None


# ===========================================================================
# Transfer loop (injected sender — no network).
# ===========================================================================
def test_avalon_upgrade_transfer_happy_path_page_math():
    payload = b"\x01" * 2000  # 3 pages @ 888,888,224
    sent: list[tuple[int, int]] = []

    async def send(line, offset, plen):
        sent.append((offset, plen))
        return UpgradeSendResult(ok=True)

    out = asyncio.run(
        run_upgrade_transfer(send, payload, "20240101", api_ver=2, uid=1234)
    )
    assert out.ok is True
    assert out.pages_sent == 3
    assert out.final_offset == 2000
    assert sent == [(0, 888), (888, 888), (1776, 224)]


def test_avalon_upgrade_transfer_err04_resync_to_zero_rotates_uid():
    payload = b"\x02" * 1000  # 2 pages @ 888,112
    calls = {"n": 0}
    uids_seen: list[int] = []
    rotated = iter([777, 888, 999])

    async def send(line, offset, plen):
        # line carries the uid; capture it
        uids_seen.append(int.from_bytes(bytes.fromhex(
            line[len("ascset|0,upgrade,"):][16:24]), "little"))
        calls["n"] += 1
        # Reject the very first page once with an offset-resync to 0.
        if calls["n"] == 1:
            return UpgradeSendResult(
                ok=False,
                err_code=UpgradeErrCode.UPGRADE_ERR_OFFSET,
                status_msg="Err04: offset (0) is not expected (0)",
            )
        return UpgradeSendResult(ok=True)

    out = asyncio.run(
        run_upgrade_transfer(
            send, payload, "v", api_ver=2, uid=555,
            uid_factory=lambda: next(rotated),
        )
    )
    assert out.ok is True
    assert out.resyncs == 1
    # First send used uid 555; after resync-to-0 the uid rotated to 777.
    assert uids_seen[0] == 555
    assert uids_seen[1] == 777
    assert out.final_offset == 1000


def test_avalon_upgrade_transfer_hard_error_returns_decoded_code():
    async def send(line, offset, plen):
        return UpgradeSendResult(
            ok=False,
            err_code=UpgradeErrCode.UPGRADE_ERR_HARDWARE,
            status_msg="Err07: hardware mismatch",
        )

    out = asyncio.run(
        run_upgrade_transfer(send, b"x" * 100, "v", api_ver=2, uid=1)
    )
    assert out.ok is False
    assert out.err_code == UpgradeErrCode.UPGRADE_ERR_HARDWARE
    assert "hardware" in out.message


def test_avalon_upgrade_transfer_unreachable_bails():
    async def send(line, offset, plen):
        return UpgradeSendResult(ok=False, err_code=None,
                                 status_msg="unreachable", contacted=False)

    out = asyncio.run(
        run_upgrade_transfer(send, b"x" * 100, "v", api_ver=2, uid=1)
    )
    assert out.ok is False
    assert out.pages_sent == 1


def test_avalon_upgrade_transfer_err04_resync_beyond_eof_fails_closed():
    # A miner (buggy or hostile) that answers a page with an Err04 resync to an
    # offset PAST end-of-file must NOT phantom-complete: without the bound check
    # `offset = reset_to` would jump past file_size, exit `while offset <
    # file_size`, and return ok=True on an INCOMPLETE destructive flash.
    payload = b"\x03" * 500  # 1 page @ 500

    async def send(line, offset, plen):
        return UpgradeSendResult(
            ok=False,
            err_code=UpgradeErrCode.UPGRADE_ERR_OFFSET,
            # expected (Y) is hex; 0xffffffff >> the 500-byte file.
            status_msg="Err04: offset (0) is not expected (ffffffff)",
        )

    out = asyncio.run(
        run_upgrade_transfer(send, payload, "v", api_ver=2, uid=1)
    )
    assert out.ok is False
    assert out.err_code == UpgradeErrCode.UPGRADE_ERR_OFFSET
    assert out.final_offset == 0  # never advanced past the rejected page
    assert "beyond file size" in out.message


def test_avalon_upgrade_plan_frames_offsets_and_cmd_ids():
    frames = plan_upgrade_frames(
        b"z" * 2000, api_ver=2, version="YYMMDDnn", uid=1_564_252_679,
        page_len=888, cmd_id_start=2,
    )
    assert [(f["offset"], f["payload_len"]) for f in frames] == [
        (0, 888), (888, 888), (1776, 224),
    ]
    # cmd_id increments per page from the start value.
    assert [f["cmd_id"] for f in frames] == [2, 3, 4]
    # Each planned line decodes to file_size == the whole payload (2000).
    hexpart = frames[0]["line"][len("ascset|0,upgrade,"):]
    frame0 = bytes.fromhex(hexpart)
    assert struct.unpack_from("<I", frame0, 20)[0] == 2000  # file_size
    assert frame0[12:20] == b"YYMMDDnn"


# ===========================================================================
# VERSION field capture (HWTYPE/SWTYPE/DNA/UPAPI).
# ===========================================================================
def test_avalon_upgrade_parse_version_fields():
    info = parse_avalon_version_fields(
        {"HWTYPE": "MM3v1_X3", "SWTYPE": "MM310", "DNA": "0123abcd",
         "UPAPI": "2", "VERSION": "1066-x", "PROD": "AvalonMiner 1066"}
    )
    assert info == AvalonVersionInfo(
        hwtype="MM3v1_X3", swtype="MM310", dna="0123abcd", upapi=2,
        version="1066-x", prod="AvalonMiner 1066",
    )
    # UPAPI defaults to 1 when absent (fms-core behavior).
    assert parse_avalon_version_fields({"HWTYPE": "X"}).upapi == 1
    assert parse_avalon_version_fields(None) == AvalonVersionInfo()


def test_avalon_upgrade_get_info_captures_version_fields(monkeypatch):
    async def fake_version(ip, port):
        return {"VERSION": [{
            "PROD": "AvalonMiner 1066", "MODEL": "1066",
            "VERSION": "1066-19", "MAC": "aabbccddeeff",
            "HWTYPE": "MM3v1_X3", "SWTYPE": "MM310", "DNA": "cafe",
            "UPAPI": "2",
        }]}

    monkeypatch.setattr(avalon, "get_version", fake_version)
    miner = _miner()
    out = asyncio.run(AvalonBackend().get_info(miner))
    assert out.avalon_hwtype == "MM3v1_X3"
    assert out.avalon_swtype == "MM310"
    assert out.avalon_dna == "cafe"
    assert out.avalon_upapi == 2

    info = asyncio.run(AvalonBackend().get_upgrade_info(_miner()))
    assert info.hwtype == "MM3v1_X3" and info.upapi == 2


# ===========================================================================
# Backend OTA op — plan-only (no contact) + gated live path.
# ===========================================================================
def test_avalon_upgrade_op_plan_only_never_contacts(monkeypatch):
    def boom(*a, **k):  # any socket use is a failure
        raise AssertionError("firmware_upgrade_op must not contact in plan mode")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    aup = _synth_aup(0) + b"P" * 2000
    out = asyncio.run(
        AvalonBackend().firmware_upgrade_op(
            _miner(), aup, "20240101", api_ver=1
        )
    )
    assert out.status == avalon.OP_UNSUPPORTED
    assert out.device_contact is False
    # api_ver=1 → header stripped (92 B), 2000 payload bytes → 3 pages @ 888.
    assert "3 page" in out.message


def test_avalon_upgrade_op_uses_upapi_when_api_ver_unset():
    aup = _synth_aup(0) + b"P" * 100
    out = asyncio.run(
        AvalonBackend().firmware_upgrade_op(
            _miner(), aup, "v", api_ver=0, upapi_ver=1
        )
    )
    # Effective api_ver resolved to the UPAPI (1) → header stripped, 1 page.
    assert "api_ver=1" in out.message
    assert "1 page" in out.message


def test_avalon_upgrade_op_confirmed_runs_transfer_over_mock_socket(monkeypatch):
    # Fully-mocked socket that ACKs every page (Code=119). No real network.
    from tests.test_avalon_backend import _patch_open_connection, _status_json

    _patch_open_connection(monkeypatch, reply=_status_json(119, "ASC set OK"))
    body = b"Q" * 1500  # api_ver=2 keeps payload as-is → 2 pages @ 888,612
    out = asyncio.run(
        AvalonBackend().firmware_upgrade_op(
            _miner(), body, "20240101", api_ver=2, confirm=True
        )
    )
    assert out.status == avalon.OP_SUCCESS
    assert out.device_contact is True
    assert "pages=2" in out.message
