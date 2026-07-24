# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the Canaan K230 KBURN transport (Phase 1: transport + read-only probe).

Everything here runs with NO hardware and NO libusb — the frame codec is pure,
and :class:`KBurnMockDevice` emulates the wire protocol. Covers: 60-byte frame
round-trip encode/decode, ``send_cmd`` reply validation (good + bad result +
cmd mismatch), NOP accept-any-result, the never-speculative-drain discipline,
``detect_mode`` BROM vs loader vs invalid, endpoint re-discovery per ``open()``,
``probe`` / ``get_info`` / ``get_capacity`` against the mock, the EP0 helpers,
clean import when pyusb is absent, and the Phase 2-4 NotImplementedError stubs.
"""

from __future__ import annotations

import struct

import pytest

from dcent_toolbox.transport import k230_kburn as k
from dcent_toolbox.transport.k230_kburn import (
    CMD_DEV_GET_INFO,
    CMD_DEV_PROBE,
    CMD_FLAG_DEV_TO_HOST,
    CMD_NONE,
    CMD_REBOOT,
    DEV_BROM,
    DEV_INVALID,
    DEV_UBOOT,
    HEADER_SIZE,
    K230_PID,
    K230_VID,
    MAX_DATA_SIZE,
    MEDIUM_SPI_NAND,
    PACKET_SIZE,
    REBOOT_MARK,
    K230DependencyError,
    K230DeviceInfo,
    K230Error,
    K230Kburn,
    K230ProtocolError,
    KBurnMockDevice,
    decode_frame,
    encode_frame,
)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _open_transport(mode: str = "loader", **kwargs) -> tuple[K230Kburn, KBurnMockDevice]:
    dev = KBurnMockDevice(mode=mode, **kwargs)
    tp = K230Kburn(dev=dev)
    tp.open()
    return tp, dev


# ---------------------------------------------------------------------------
# constants parity (guard against silent drift from the RE spec)
# ---------------------------------------------------------------------------


def test_protocol_constants_match_spec():
    assert (K230_VID, K230_PID) == (0x29F1, 0x0230)
    assert (PACKET_SIZE, HEADER_SIZE, MAX_DATA_SIZE) == (60, 6, 54)
    assert CMD_FLAG_DEV_TO_HOST == 0x8000
    assert k.RESULT_OK == 0x0001
    assert (CMD_NONE, CMD_REBOOT, CMD_DEV_PROBE, CMD_DEV_GET_INFO) == (0x00, 0x01, 0x10, 0x11)
    assert (k.CMD_ERASE_LBA, k.CMD_WRITE_LBA) == (0x20, 0x21)
    assert MEDIUM_SPI_NAND == 3
    assert k.LOADER_ADDRESS == 0x80360000
    assert k.BROM_PAGE_SIZE == 1000
    assert REBOOT_MARK == 0x52626F74
    assert (k.CTRL_IN_VENDOR_DEVICE, k.CTRL_OUT_VENDOR_DEVICE) == (0xC0, 0x40)


# ---------------------------------------------------------------------------
# frame codec round-trip
# ---------------------------------------------------------------------------


def test_frame_roundtrip():
    payload = bytes([MEDIUM_SPI_NAND, 0xFF])
    frame = encode_frame(CMD_DEV_PROBE, payload)
    assert len(frame) == PACKET_SIZE
    cmd, result, dsize, out = decode_frame(frame)
    assert cmd == CMD_DEV_PROBE
    assert result == 0
    assert dsize == len(payload)
    assert out == payload


def test_encode_frame_exact_layout_and_padding():
    frame = encode_frame(CMD_DEV_PROBE, bytes([3, 0xFF]))
    # header <HHH> = (cmd, result=0, dsize=2)
    assert frame[:HEADER_SIZE] == struct.pack("<HHH", 0x10, 0, 2)
    assert frame[HEADER_SIZE:HEADER_SIZE + 2] == bytes([3, 0xFF])
    # remainder is 0x00-padded to fill 60 bytes
    assert frame[HEADER_SIZE + 2:] == b"\x00" * (MAX_DATA_SIZE - 2)


def test_encode_frame_result_field():
    frame = encode_frame(CMD_DEV_PROBE | CMD_FLAG_DEV_TO_HOST, b"\x00" * 16, result=1)
    cmd, result, dsize, _ = decode_frame(frame)
    assert cmd == (CMD_DEV_PROBE | CMD_FLAG_DEV_TO_HOST)
    assert result == 1
    assert dsize == 16


def test_encode_frame_rejects_oversize_payload():
    with pytest.raises(K230ProtocolError):
        encode_frame(CMD_DEV_PROBE, b"\x00" * (MAX_DATA_SIZE + 1))


def test_decode_frame_rejects_short_frame():
    with pytest.raises(K230ProtocolError):
        decode_frame(b"\x00\x00")


# ---------------------------------------------------------------------------
# send_cmd reply validation
# ---------------------------------------------------------------------------


def test_send_cmd_good_reply():
    tp, dev = _open_transport()
    data = tp.send_cmd(CMD_DEV_PROBE, bytes([MEDIUM_SPI_NAND, 0xFF]), expect=16)
    assert len(data) == 16
    assert dev.read_count == 1
    # exactly one command frame was written for this send_cmd
    assert dev.written_frames[-1][0] == CMD_DEV_PROBE


def test_send_cmd_bad_result_raises():
    tp, _ = _open_transport(bad_result_cmds={CMD_DEV_PROBE})
    with pytest.raises(K230ProtocolError, match="device error"):
        tp.send_cmd(CMD_DEV_PROBE, bytes([MEDIUM_SPI_NAND, 0xFF]), expect=16)


def test_send_cmd_cmd_mismatch_raises():
    tp, _ = _open_transport(mismatch_cmds={CMD_DEV_PROBE})
    with pytest.raises(K230ProtocolError, match="cmd mismatch"):
        tp.send_cmd(CMD_DEV_PROBE, bytes([MEDIUM_SPI_NAND, 0xFF]), expect=16)


def test_send_cmd_size_mismatch_raises():
    tp, _ = _open_transport()
    # DEV_PROBE really returns 16 bytes; asserting a different expect trips the
    # size check.
    with pytest.raises(K230ProtocolError, match="reply size"):
        tp.send_cmd(CMD_DEV_PROBE, bytes([MEDIUM_SPI_NAND, 0xFF]), expect=32)


def test_send_cmd_requires_open():
    tp = K230Kburn(dev=KBurnMockDevice())
    with pytest.raises(K230Error, match="not open"):
        tp.send_cmd(CMD_DEV_PROBE, b"", expect=16)


def test_nop_accepts_any_result():
    tp, dev = _open_transport()
    # NOP reply carries a non-OK result by design; must not raise.
    out = tp.nop()
    assert out is not None
    assert dev.written_frames[-1][0] == CMD_NONE
    assert dev.read_count == 1  # exactly one (guaranteed) read, no pre-drain


# ---------------------------------------------------------------------------
# never-speculative-drain discipline
# ---------------------------------------------------------------------------


def test_no_reply_command_does_not_read():
    """A no-reply command (expect=0, non-NOP) must not issue a bulk IN read."""
    tp, dev = _open_transport()
    result = tp.send_cmd(CMD_REBOOT, struct.pack("<Q", REBOOT_MARK), expect=0)
    assert result is None
    assert dev.write_count == 1
    assert dev.read_count == 0  # the never-drain rule


def test_readback_command_reads_exactly_once():
    tp, dev = _open_transport()
    tp.send_cmd(CMD_DEV_GET_INFO, b"", expect=32)
    assert dev.read_count == 1


# ---------------------------------------------------------------------------
# detect_mode
# ---------------------------------------------------------------------------


def test_detect_mode_brom():
    dev = KBurnMockDevice(mode="brom")
    tp = K230Kburn(dev=dev)
    assert tp.detect_mode() == DEV_BROM
    assert "K230" in tp.banner


def test_detect_mode_loader():
    dev = KBurnMockDevice(mode="loader")
    tp = K230Kburn(dev=dev)
    assert tp.detect_mode() == DEV_UBOOT
    assert "Uboot Stage" in tp.banner


def test_detect_mode_invalid():
    dev = KBurnMockDevice(mode="invalid")
    tp = K230Kburn(dev=dev)
    assert tp.detect_mode() == DEV_INVALID


# ---------------------------------------------------------------------------
# endpoint re-discovery per open()
# ---------------------------------------------------------------------------


def test_open_discovers_bulk_endpoints_loader():
    tp, _ = _open_transport(mode="loader")
    assert tp.ep_out == 0x02  # loader bulk OUT #2
    assert tp.ep_in == (0x02 | 0x80)


def test_open_rediscovers_endpoints_brom_vs_loader():
    # BROM uses OUT #1; the loader uses OUT #2 — the transport must re-discover
    # per mode and never carry an endpoint across the switch.
    brom, _ = _open_transport(mode="brom")
    assert brom.ep_out == 0x01
    loader, _ = _open_transport(mode="loader")
    assert loader.ep_out == 0x02


def test_open_ignores_non_bulk_endpoints():
    # The mock interface has an interrupt IN (0x83) that must not be picked.
    tp, _ = _open_transport(mode="loader")
    assert tp.ep_in != 0x83


def test_open_without_device_raises():
    tp = K230Kburn()
    with pytest.raises(K230Error):
        tp.open()


# ---------------------------------------------------------------------------
# probe / get_info / get_capacity
# ---------------------------------------------------------------------------


def test_probe_returns_and_caches_chunk_sizes():
    tp, dev = _open_transport(out_chunk=4096, in_chunk=2048)
    out_chunk, in_chunk = tp.probe(MEDIUM_SPI_NAND)
    assert (out_chunk, in_chunk) == (4096, 2048)
    assert tp.out_chunk == 4096
    # probe NOPs first, then sends DEV_PROBE with [medium, 0xFF]
    probe_frame = dev.written_frames[-1]
    assert probe_frame[0] == CMD_DEV_PROBE
    assert probe_frame[3] == bytes([MEDIUM_SPI_NAND, 0xFF])


def test_probe_zero_out_chunk_raises():
    tp, _ = _open_transport(out_chunk=0)
    with pytest.raises(K230ProtocolError, match="zero out_chunk"):
        tp.probe(MEDIUM_SPI_NAND)


def test_get_info_decodes_geometry_and_bitfields():
    tp, _ = _open_transport(
        capacity=0x10000000,
        block_size=2048,
        erase_size=0x20000,
        timeout_ms=60000,
        write_protect=0,
        media_type=MEDIUM_SPI_NAND,
        valid=True,
    )
    info = tp.get_info()
    assert isinstance(info, K230DeviceInfo)
    assert info.capacity == 0x10000000
    assert info.block_size == 2048
    assert info.erase_size == 0x20000
    assert info.timeout_ms == 60000
    assert info.write_protect == 0
    assert info.media_type == MEDIUM_SPI_NAND
    assert info.valid is True


def test_get_info_zero_block_size_falls_back_to_512():
    tp, _ = _open_transport(block_size=0)
    info = tp.get_info()
    assert info.block_size == 512


def test_get_capacity_convenience():
    tp, _ = _open_transport(capacity=0x08000000)
    assert tp.get_capacity() == 0x08000000


# ---------------------------------------------------------------------------
# EP0 control helpers
# ---------------------------------------------------------------------------


def test_set_data_address_issues_correct_ctrl_transfer():
    dev = KBurnMockDevice(mode="brom")
    tp = K230Kburn(dev=dev)
    tp.set_data_address(k.LOADER_ADDRESS)
    assert dev.set_data_address_value == k.LOADER_ADDRESS
    # wValue = addr>>16, wIndex = addr & 0xFFFF
    _, bReq, wValue, wIndex = dev.ctrl_log[-1]
    assert bReq == k.EP0_SET_DATA_ADDRESS
    assert wValue == (k.LOADER_ADDRESS >> 16) & 0xFFFF
    assert wIndex == k.LOADER_ADDRESS & 0xFFFF


def test_prog_start_issues_correct_ctrl_transfer():
    dev = KBurnMockDevice(mode="brom")
    tp = K230Kburn(dev=dev)
    tp.prog_start(k.LOADER_ADDRESS)
    assert dev.prog_start_value == k.LOADER_ADDRESS
    _, bReq, _, _ = dev.ctrl_log[-1]
    assert bReq == k.EP0_PROG_START


# ---------------------------------------------------------------------------
# pyusb-absent behavior + read-only enumeration
# ---------------------------------------------------------------------------


def test_module_imports_and_exposes_have_pyusb_flag():
    assert isinstance(k.HAVE_PYUSB, bool)


def test_find_without_pyusb_raises_dependency_error():
    if k.HAVE_PYUSB:
        pytest.skip("pyusb is installed in this environment")
    tp = K230Kburn()
    with pytest.raises(K230DependencyError):
        tp.find()


def test_list_devices_without_pyusb_returns_empty():
    if k.HAVE_PYUSB:
        pytest.skip("pyusb is installed in this environment")
    assert k.list_devices() == []


# ---------------------------------------------------------------------------
# Phase 2-4 stubs must be explicitly unimplemented (no erase/write in Phase 1)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "call",
    [
        lambda tp: tp.upload_loader(b"\x00" * 16),
        lambda tp: tp.wait_for_reenum(),
        lambda tp: tp.erase(0x0C800000, 0x03800000),
        lambda tp: tp.write_image(b"\x00" * 16, 0),
        lambda tp: tp.reboot(),
    ],
)
def test_phase_2_4_operations_are_stubbed(call):
    tp, _ = _open_transport()
    with pytest.raises(NotImplementedError):
        call(tp)
