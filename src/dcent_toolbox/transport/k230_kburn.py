# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
#
# ---------------------------------------------------------------------------
# Canaan K230 "KBURN" USB flash transport — Phase 1 (transport + read-only probe)
#
# The KBURN wire protocol (60-byte frame, EP0 vendor requests, opcode set,
# KDIMG container) is Canaan's own OPEN protocol, published under the MIT
# license as `kendryte/k230_flash_py` (© 2025 Canaan INC). The protocol
# constants and framing logic below are a clean Python port of that MIT source
# (verified byte-for-byte in the DCENT RE spec) and carry Canaan's MIT notice.
# This D-Central implementation as a whole is distributed under GPL-3.0-only
# (MIT is GPL-compatible; the MIT attribution above is preserved per the port).
#
# Spec: internal development notes
# Plan: internal development notes (Phase 1)
# ---------------------------------------------------------------------------

"""pyusb-based KBURN transport for the Canaan K230 (Avalon Nano 3s / Avalon Q).

Phase 1 scope: the 60-byte frame codec, ``send_cmd`` with reply validation, the
EP0 vendor control-transfer helpers, and the **read-only** device operations
(``detect_mode`` / ``probe`` / ``get_info`` / ``get_capacity``). No erase, no
write, and no loader upload happen here — those are Phase 2-4 and are left as
clearly-marked ``NotImplementedError`` stubs, so a Phase-1 build performs no
erase, write, or loader-upload operation against a device.

Design rules baked in (from the RE spec §5.1, §8):

* **Never speculatively drain a bulk IN read.** A bulk IN read is issued *only*
  when the protocol guarantees a reply is coming. ``send_cmd`` for a no-reply
  command (e.g. REBOOT) writes the frame and returns without reading. Unlike the
  WebUSB reference, this Python port does **not** do the timeout-race / pre-read
  drain dance — libusb read timeouts cancel cleanly, so there is never a stale
  transfer to flush.
* **Endpoints are re-discovered on every ``open()``.** BROM uses bulk-OUT #1,
  the loader uses bulk-OUT #2 (same ``29F1:0230`` VID:PID) — carrying an old
  endpoint number across the BROM→loader switch sends probes into a black hole.
* **IN reads are exactly one KBURN packet (60 bytes).** The 512-byte
  max-packet rounding is a WebUSB-only quirk and is not needed under pyusb.

``pyusb`` is an optional dependency (the ``[k230]`` extra). This module imports
cleanly without it; only the operations that actually touch USB hardware raise
:class:`K230DependencyError` when it is missing. All framing/validation logic is
exercisable against :class:`KBurnMockDevice` with no libusb present.
"""

from __future__ import annotations

import struct
from array import array
from collections import deque
from dataclasses import dataclass
from typing import Optional

# --- optional pyusb backend -------------------------------------------------
try:  # pragma: no cover - trivial import guard
    import usb.core as _usb_core  # type: ignore

    HAVE_PYUSB = True
    _USBError = _usb_core.USBError
except ImportError:  # pragma: no cover - exercised when the extra is absent
    _usb_core = None  # type: ignore
    HAVE_PYUSB = False

    class _USBError(Exception):  # type: ignore
        """Fallback stand-in for ``usb.core.USBError`` when pyusb is absent."""


# ---------------------------------------------------------------------------
# Protocol constants (ported from Canaan k230_flash_py, MIT © 2025 Canaan INC)
# ---------------------------------------------------------------------------

K230_VID = 0x29F1  # Canaan
K230_PID = 0x0230

# EP0 vendor requests (device recipient).
EP0_GET_CPU_INFO = 0
EP0_SET_DATA_ADDRESS = 1
EP0_SET_DATA_LENGTH = 2  # defined upstream, unused
EP0_PROG_START = 4

# bmRequestType: vendor + device recipient.
CTRL_IN_VENDOR_DEVICE = 0xC0  # IN  | TYPE_VENDOR | RECIPIENT_DEVICE
CTRL_OUT_VENDOR_DEVICE = 0x40  # OUT | TYPE_VENDOR | RECIPIENT_DEVICE

# Device modes (from the GET_CPU_INFO banner string).
DEV_INVALID = 0
DEV_BROM = 1
DEV_UBOOT = 2

# KBURN fixed frame.
PACKET_SIZE = 60
HEADER_SIZE = 6
MAX_DATA_SIZE = PACKET_SIZE - HEADER_SIZE  # 54
CMD_FLAG_DEV_TO_HOST = 0x8000
RESULT_OK = 0x0001

# KBURN opcodes.
CMD_NONE = 0x00  # NOP — clears device error state; reply result accepted as-is
CMD_REBOOT = 0x01
CMD_DEV_PROBE = 0x10
CMD_DEV_GET_INFO = 0x11
CMD_ERASE_LBA = 0x20  # Phase 4
CMD_WRITE_LBA = 0x21  # Phase 4
CMD_WRITE_LBA_CHUNK = 0x22  # loader-defined, unused
CMD_READ_LBA = 0x23  # loader-defined; verify-by-readback (later phase)
CMD_READ_LBA_CHUNK = 0x24

# Media type enum.
MEDIUM_INVALID = 0
MEDIUM_EMMC = 1
MEDIUM_SDCARD = 2
MEDIUM_SPI_NAND = 3
MEDIUM_SPI_NOR = 4
MEDIUM_OTP = 5

# Loader staging (Phase 2).
LOADER_ADDRESS = 0x80360000
BROM_PAGE_SIZE = 1000  # K230_SRAM_PAGE_SIZE
REBOOT_MARK = 0x52626F74  # bytes LE: 74 6F 62 52 = 't''o''b''R'

# TNA data-partition fallback (Phase 4 anti-brick).
DATA_PART_OFFSET = 0x0C800000
DATA_PART_ERASE = 0x03800000

# Timeouts (ms).
EP0_TIMEOUT_MS = 1000
WRITE_TIMEOUT_MS = 1000
DEFAULT_REPLY_TIMEOUT_MS = 8000

# Endpoint descriptor bit helpers (avoid a hard usb.util dependency).
_ENDPOINT_DIR_IN = 0x80
_ENDPOINT_TYPE_MASK = 0x03
_ENDPOINT_TYPE_BULK = 0x02

# GET_CPU_INFO banner read length.
GET_CPU_INFO_LEN = 32

__all__ = [
    "HAVE_PYUSB",
    "K230_VID",
    "K230_PID",
    "DEV_INVALID",
    "DEV_BROM",
    "DEV_UBOOT",
    "MEDIUM_SPI_NAND",
    "PACKET_SIZE",
    "REBOOT_MARK",
    "LOADER_ADDRESS",
    "K230Error",
    "K230DependencyError",
    "K230DeviceNotFoundError",
    "K230ProtocolError",
    "K230DeviceInfo",
    "K230Kburn",
    "encode_frame",
    "decode_frame",
    "list_devices",
]


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class K230Error(Exception):
    """Base error for the K230 KBURN transport."""


class K230DependencyError(K230Error):
    """Raised when a USB-touching op is requested but pyusb is not installed."""


class K230DeviceNotFoundError(K230Error):
    """Raised when no ``29F1:0230`` device is present in BOOT/download mode."""


class K230ProtocolError(K230Error):
    """Raised on a malformed frame or a device-reported command failure."""


# ---------------------------------------------------------------------------
# Frame codec (pure, hardware-free — the testable core)
# ---------------------------------------------------------------------------


def encode_frame(cmd: int, payload: bytes = b"", result: int = 0) -> bytes:
    """Encode a fixed 60-byte KBURN frame.

    Layout: ``<HHH>`` = ``(cmd, result, data_size)`` header + up to 54 payload
    bytes, right-padded with ``0x00`` to :data:`PACKET_SIZE`.
    """
    payload = bytes(payload)
    if len(payload) > MAX_DATA_SIZE:
        raise K230ProtocolError(
            f"payload {len(payload)} B exceeds MAX_DATA_SIZE ({MAX_DATA_SIZE})"
        )
    header = struct.pack("<HHH", cmd & 0xFFFF, result & 0xFFFF, len(payload))
    return header + payload.ljust(MAX_DATA_SIZE, b"\x00")


def decode_frame(raw: bytes) -> tuple[int, int, int, bytes]:
    """Decode a KBURN frame → ``(cmd, result, data_size, payload)``.

    ``payload`` is the first ``data_size`` bytes of the packet body.
    """
    raw = bytes(raw)
    if len(raw) < HEADER_SIZE:
        raise K230ProtocolError(f"short frame: {len(raw)} B < header {HEADER_SIZE}")
    cmd, result, dsize = struct.unpack("<HHH", raw[:HEADER_SIZE])
    body = raw[HEADER_SIZE:]
    payload = body[:dsize]
    return cmd, result, dsize, payload


# ---------------------------------------------------------------------------
# Device info
# ---------------------------------------------------------------------------


@dataclass
class K230DeviceInfo:
    """Decoded ``DEV_GET_INFO`` reply (SPI-NAND geometry + status bits)."""

    capacity: int
    block_size: int
    erase_size: int
    timeout_ms: int
    write_protect: int
    media_type: int
    valid: bool


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------


class K230Kburn:
    """KBURN transport over a pyusb (or mock) device handle.

    Construct with an injected ``dev`` for testing (e.g.
    :class:`KBurnMockDevice`), or call :meth:`find` to locate a real
    ``29F1:0230`` device via pyusb. Always call :meth:`open` before issuing
    commands — it (re-)discovers the bulk endpoints for the current USB mode.
    """

    def __init__(self, dev: object | None = None):
        self.dev = dev
        self.ep_in: Optional[int] = None
        self.ep_out: Optional[int] = None
        self.banner: str = ""
        # Learned from PROBE / GET_INFO (defaults are conservative fallbacks).
        self.out_chunk: int = 512
        self.in_chunk: int = 512
        self.block_size: int = 512
        self.capacity: int = 0

    # ---- acquisition -------------------------------------------------------

    def find(self) -> object:
        """Locate a K230 in BOOT/download mode via pyusb. Requires ``[k230]``."""
        if not HAVE_PYUSB:
            raise K230DependencyError(
                "pyusb is not installed. Install the K230 extra: "
                "pip install 'dcent-toolbox[k230]'"
            )
        dev = _usb_core.find(idVendor=K230_VID, idProduct=K230_PID)
        if dev is None:
            raise K230DeviceNotFoundError(
                f"No K230 ({K230_VID:#06x}:{K230_PID:#06x}) found in BOOT mode. "
                "Hold the recovery button by the USB-C port, plug the A-to-A "
                "cable, power on, release after ~2 s."
            )
        self.dev = dev
        return dev

    def open(self) -> None:
        """(Re-)discover the bulk IN+OUT endpoints for the current USB mode.

        Endpoint numbers differ between BROM (OUT #1) and loader (OUT #2), so
        this MUST be called after every (re-)enumeration. Never carry an
        endpoint number across the BROM→loader switch.
        """
        if self.dev is None:
            raise K230Error("no device; call find() or inject a dev first")
        self.ep_in = self.ep_out = None
        # Configuration may already be set (loader re-enum) — that is fine.
        try:
            self.dev.set_configuration()
        except _USBError:
            pass
        cfg = self.dev.get_active_configuration()
        for intf in cfg:
            ep_in = ep_out = None
            for ep in intf:
                addr = ep.bEndpointAddress
                if (ep.bmAttributes & _ENDPOINT_TYPE_MASK) != _ENDPOINT_TYPE_BULK:
                    continue
                if addr & _ENDPOINT_DIR_IN:
                    ep_in = addr
                else:
                    ep_out = addr
            if ep_in is not None and ep_out is not None:
                self.ep_in, self.ep_out = ep_in, ep_out
                return
        raise K230Error("no interface exposing both bulk IN and bulk OUT endpoints")

    def _require_open(self) -> None:
        if self.dev is None or self.ep_in is None or self.ep_out is None:
            raise K230Error("transport not open; call open() first")

    # ---- EP0 vendor control transfers (BROM stage) -------------------------

    def detect_mode(self) -> int:
        """Probe the USB mode via ``GET_CPU_INFO`` (read-only, EP0).

        Returns :data:`DEV_UBOOT` (loader up), :data:`DEV_BROM` (ROM
        bootloader), or :data:`DEV_INVALID`.
        """
        if self.dev is None:
            raise K230Error("no device; call find() or inject a dev first")
        try:
            raw = self.dev.ctrl_transfer(
                CTRL_IN_VENDOR_DEVICE,
                EP0_GET_CPU_INFO,
                0,
                0,
                GET_CPU_INFO_LEN,
                timeout=EP0_TIMEOUT_MS,
            )
        except _USBError:
            return DEV_INVALID
        banner = bytes(raw).split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        self.banner = banner
        if "Uboot Stage" in banner:
            return DEV_UBOOT
        if "K230" in banner:
            return DEV_BROM
        return DEV_INVALID

    def _ep0_set_address(self, request: int, address: int) -> None:
        self.dev.ctrl_transfer(
            CTRL_OUT_VENDOR_DEVICE,
            request,
            (address >> 16) & 0xFFFF,
            address & 0xFFFF,
            None,
            timeout=EP0_TIMEOUT_MS,
        )

    def set_data_address(self, address: int = LOADER_ADDRESS) -> None:
        """EP0 ``SET_DATA_ADDRESS`` — SRAM dest for the next bulk stream (BROM).

        Primitive used by the Phase-2 loader upload; harmless on its own.
        """
        if self.dev is None:
            raise K230Error("no device")
        self._ep0_set_address(EP0_SET_DATA_ADDRESS, address)

    def prog_start(self, address: int = LOADER_ADDRESS) -> None:
        """EP0 ``PROG_START`` — jump BROM → uploaded loader at ``address``.

        Primitive used by the Phase-2 loader upload. Only meaningful after a
        loader image has been streamed to ``address``.
        """
        if self.dev is None:
            raise K230Error("no device")
        self._ep0_set_address(EP0_PROG_START, address)

    # ---- KBURN framing -----------------------------------------------------

    def send_cmd(
        self,
        cmd: int,
        payload: bytes = b"",
        expect: int = 0,
        timeout: int = DEFAULT_REPLY_TIMEOUT_MS,
    ) -> Optional[bytes]:
        """Write a KBURN command frame; read + validate the reply.

        Validation (RE spec §5.1):
          1. ``resp_cmd == cmd | 0x8000`` else "cmd mismatch".
          2. ``resp_result == RESULT_OK`` else "device error" — **except** for
             :data:`CMD_NONE` (NOP), whose result is accepted unconditionally.
          3. ``resp_data_size == expect`` else "size mismatch".

        Never-speculative-drain: a command with ``expect == 0`` that is not a
        NOP expects **no reply**, so no bulk IN read is issued.
        """
        self._require_open()
        frame = encode_frame(cmd, payload)
        self.dev.write(self.ep_out, frame, timeout=WRITE_TIMEOUT_MS)

        # No reply is coming — do not read. This is the never-drain rule.
        if expect == 0 and cmd != CMD_NONE:
            return None

        raw = bytes(self.dev.read(self.ep_in, PACKET_SIZE, timeout=timeout))
        rcmd, rres, rsz, data = decode_frame(raw)

        if cmd == CMD_NONE:
            # NOP exists only to flush device error state; accept any result.
            return data
        if rcmd != (cmd | CMD_FLAG_DEV_TO_HOST):
            raise K230ProtocolError(
                f"cmd mismatch: got {rcmd:#06x}, expected {cmd | CMD_FLAG_DEV_TO_HOST:#06x}"
            )
        if rres != RESULT_OK:
            raise K230ProtocolError(
                f"device error: result {rres:#06x} for cmd {cmd:#04x}"
            )
        if rsz != expect:
            raise K230ProtocolError(f"reply size {rsz} != expected {expect}")
        return data

    def nop(self) -> Optional[bytes]:
        """Send a NOP (``CMD_NONE``) to clear device error state.

        The loader replies ``"NOT SUPPORT FUNC"`` with a non-OK result by
        design; :meth:`send_cmd` accepts it. No speculative pre-read is done —
        the NOP's own reply is the only (guaranteed) read.
        """
        return self.send_cmd(CMD_NONE, b"", expect=16)

    # ---- read-only device ops (safe on a live device) ----------------------

    def probe(self, medium: int = MEDIUM_SPI_NAND) -> tuple[int, int]:
        """``DEV_PROBE`` — select the medium, learn the bulk chunk sizes.

        Read-only w.r.t. flash contents. Returns ``(out_chunk, in_chunk)`` and
        caches them on the instance.
        """
        self.nop()
        data = self.send_cmd(CMD_DEV_PROBE, bytes([medium & 0xFF, 0xFF]), expect=16)
        out_chunk, in_chunk = struct.unpack("<QQ", data)
        if not out_chunk:
            raise K230ProtocolError("DEV_PROBE returned zero out_chunk_size")
        self.out_chunk, self.in_chunk = out_chunk, in_chunk
        return out_chunk, in_chunk

    def get_info(self) -> K230DeviceInfo:
        """``DEV_GET_INFO`` — device/media geometry + status bits (read-only)."""
        data = self.send_cmd(CMD_DEV_GET_INFO, b"", expect=32)
        cap, blk, erase, bits = struct.unpack("<QQQQ", data)
        block_size = (blk & 0xFFFFFFFF) or 512
        info = K230DeviceInfo(
            capacity=cap,
            block_size=block_size,
            erase_size=erase & 0xFFFFFFFF,
            timeout_ms=bits & 0xFFFFFFFF,
            write_protect=(bits >> 32) & 0xFF,
            media_type=(bits >> 40) & 0x7F,
            valid=bool((bits >> 47) & 1),
        )
        self.capacity, self.block_size = info.capacity, info.block_size
        return info

    def get_capacity(self) -> int:
        """Convenience: ``DEV_GET_INFO`` → capacity in bytes (read-only)."""
        return self.get_info().capacity

    # ---- Phase 2-4 stubs (NOT in this phase — leave the device untouched) --

    def upload_loader(self, loader: bytes, address: int = LOADER_ADDRESS) -> None:
        """Phase 2: stream the SPI-NAND loader to SRAM and PROG_START it.

        Not implemented in Phase 1 (transport + read-only probe). See the
        implementation plan P2 — SET_DATA_ADDRESS → 1000-byte bulk pages →
        PROG_START at ``0x80360000``.
        """
        raise NotImplementedError(
            "upload_loader is Phase 2 (loader upload + re-enum). Not implemented "
            "in the Phase-1 read-only transport."
        )

    def wait_for_reenum(self, timeout_s: float = 5.0) -> None:
        """Phase 2: wait for the loader to re-enumerate (same 29F1:0230)."""
        raise NotImplementedError(
            "wait_for_reenum is Phase 2 (re-enum dance). Not implemented in "
            "the Phase-1 read-only transport."
        )

    def erase(self, offset: int, size: int) -> None:
        """Phase 4: ``ERASE_LBA`` full-range erase. NOT a Phase-1 operation."""
        raise NotImplementedError(
            "erase (CMD_ERASE_LBA) is Phase 4 (destructive). Not implemented in "
            "the Phase-1 read-only transport."
        )

    def write_image(self, data: bytes, offset: int) -> None:
        """Phase 4: ``WRITE_LBA`` + raw bulk stream. NOT a Phase-1 operation."""
        raise NotImplementedError(
            "write_image (CMD_WRITE_LBA) is Phase 4 (destructive). Not "
            "implemented in the Phase-1 read-only transport."
        )

    def reboot(self) -> None:
        """Phase 4: ``REBOOT`` at the end of a flash. NOT a Phase-1 operation."""
        raise NotImplementedError(
            "reboot (CMD_REBOOT) is Phase 4 (part of the write/flash "
            "orchestration). Not implemented in the Phase-1 read-only transport."
        )


# ---------------------------------------------------------------------------
# Read-only device enumeration (guarded)
# ---------------------------------------------------------------------------


def list_devices() -> list[dict]:
    """Enumerate ``29F1:0230`` devices via pyusb (read-only; no mode probe).

    Returns a list of ``{vid, pid, bus, address}`` dicts. Empty when pyusb is
    absent or no device is present. Mode (BROM/loader) is determined by opening
    the device and calling :meth:`K230Kburn.detect_mode`, which is left to the
    caller (Phase-5 CLI ``--list``).
    """
    if not HAVE_PYUSB:
        return []
    devices = []
    for dev in _usb_core.find(find_all=True, idVendor=K230_VID, idProduct=K230_PID):
        devices.append(
            {
                "vid": f"0x{K230_VID:04X}",
                "pid": f"0x{K230_PID:04X}",
                "bus": getattr(dev, "bus", None),
                "address": getattr(dev, "address", None),
            }
        )
    return devices


# ---------------------------------------------------------------------------
# Mock device — emulates the KBURN frame protocol with no libusb present
# ---------------------------------------------------------------------------


class _MockEndpoint:
    def __init__(self, address: int, attributes: int):
        self.bEndpointAddress = address
        self.bmAttributes = attributes


class _MockInterface:
    def __init__(self, endpoints: list[_MockEndpoint]):
        self._endpoints = endpoints

    def __iter__(self):
        return iter(self._endpoints)


class _MockConfiguration:
    def __init__(self, interfaces: list[_MockInterface]):
        self._interfaces = interfaces

    def __iter__(self):
        return iter(self._interfaces)


class KBurnMockDevice:
    """A pyusb-shaped fake that emulates the KBURN frame protocol.

    Provides the ``set_configuration`` / ``get_active_configuration`` /
    ``ctrl_transfer`` / ``write`` / ``read`` surface that :class:`K230Kburn`
    drives, so every framing, validation, and read-only op is testable with no
    libusb backend. Command writes enqueue the matching reply for the next read;
    a no-reply command (REBOOT) enqueues nothing, which makes an accidental
    speculative read observable (it raises).

    Knobs:
      * ``mode`` — ``"brom"`` / ``"loader"`` / ``"invalid"`` selects the
        GET_CPU_INFO banner and the bulk-OUT endpoint number (BROM #1, loader
        #2).
      * ``bad_result_cmds`` — opcodes answered with a non-OK result.
      * ``mismatch_cmds`` — opcodes answered with a wrong echo cmd.
    """

    _BANNERS = {
        "brom": b"K230 BootROM v1.0",
        "loader": b"Uboot Stage for K230",
        "invalid": b"???",
    }

    def __init__(
        self,
        mode: str = "loader",
        *,
        out_chunk: int = 2048,
        in_chunk: int = 2048,
        capacity: int = 256 * 1024 * 1024,
        block_size: int = 2048,
        erase_size: int = 0x20000,
        timeout_ms: int = 60000,
        write_protect: int = 0,
        media_type: int = MEDIUM_SPI_NAND,
        valid: bool = True,
        bad_result_cmds: set[int] | None = None,
        mismatch_cmds: set[int] | None = None,
    ):
        self.mode = mode
        self.out_chunk = out_chunk
        self.in_chunk = in_chunk
        self.capacity = capacity
        self.block_size = block_size
        self.erase_size = erase_size
        self.timeout_ms = timeout_ms
        self.write_protect = write_protect
        self.media_type = media_type
        self.valid = valid
        self.bad_result_cmds = set(bad_result_cmds or ())
        self.mismatch_cmds = set(mismatch_cmds or ())

        # Observability for tests.
        self.write_count = 0
        self.read_count = 0
        self.ctrl_count = 0
        self.written_frames: list[tuple[int, int, int, bytes]] = []
        self.raw_writes: list[bytes] = []
        self.ctrl_log: list[tuple[int, int, int, int]] = []
        self.set_data_address_value: Optional[int] = None
        self.prog_start_value: Optional[int] = None
        self.configured = False

        self._reply_queue: deque[bytes] = deque()

        # Bulk endpoints: BROM OUT #1, loader OUT #2 (IN mirrors +0x80). Include
        # an interrupt IN to prove the bulk-only endpoint filter in open().
        out_ep = 0x01 if mode == "brom" else 0x02
        in_ep = out_ep | _ENDPOINT_DIR_IN
        self._config = _MockConfiguration(
            [
                _MockInterface(
                    [
                        _MockEndpoint(0x83, 0x03),  # interrupt IN — must be ignored
                        _MockEndpoint(in_ep, _ENDPOINT_TYPE_BULK),
                        _MockEndpoint(out_ep, _ENDPOINT_TYPE_BULK),
                    ]
                )
            ]
        )

    # ---- pyusb device surface ---------------------------------------------

    def set_configuration(self, *args, **kwargs) -> None:
        self.configured = True

    def get_active_configuration(self):
        return self._config

    def ctrl_transfer(
        self,
        bmRequestType: int,
        bRequest: int,
        wValue: int,
        wIndex: int,
        data_or_wlength,
        timeout: int | None = None,
    ):
        self.ctrl_count += 1
        self.ctrl_log.append((bmRequestType, bRequest, wValue, wIndex))
        if bmRequestType == CTRL_IN_VENDOR_DEVICE and bRequest == EP0_GET_CPU_INFO:
            wlen = int(data_or_wlength)
            banner = self._BANNERS.get(self.mode, b"???")
            buf = banner[:wlen].ljust(wlen, b"\x00")
            return array("B", buf)
        if bmRequestType == CTRL_OUT_VENDOR_DEVICE and bRequest == EP0_SET_DATA_ADDRESS:
            self.set_data_address_value = ((wValue & 0xFFFF) << 16) | (wIndex & 0xFFFF)
            return 0
        if bmRequestType == CTRL_OUT_VENDOR_DEVICE and bRequest == EP0_PROG_START:
            self.prog_start_value = ((wValue & 0xFFFF) << 16) | (wIndex & 0xFFFF)
            return 0
        raise _USBError(f"mock: unexpected ctrl_transfer bRequest={bRequest}")

    def write(self, ep: int, data, timeout: int | None = None) -> int:
        self.write_count += 1
        data = bytes(data)
        if len(data) == PACKET_SIZE:
            cmd, result, dsize, payload = decode_frame(data)
            self.written_frames.append((cmd, result, dsize, payload))
            self._handle_command(cmd, payload)
        else:
            # Raw bulk stream (Phase-4 write payload / loader pages) — recorded
            # but not interpreted in the Phase-1 mock.
            self.raw_writes.append(data)
        return len(data)

    def read(self, ep: int, size: int, timeout: int | None = None):
        self.read_count += 1
        if not self._reply_queue:
            # A read with nothing queued means the caller speculatively drained.
            raise _USBError("mock: bulk IN read with no reply queued")
        return array("B", self._reply_queue.popleft())

    # ---- reply synthesis ---------------------------------------------------

    def _reply(self, cmd: int, payload: bytes) -> bytes:
        rcmd = cmd | CMD_FLAG_DEV_TO_HOST
        if cmd in self.mismatch_cmds:
            rcmd ^= 0x0001  # deliberately wrong echo
        result = 0x0000 if cmd in self.bad_result_cmds else RESULT_OK
        return encode_frame(rcmd, payload, result=result)

    def _handle_command(self, cmd: int, payload: bytes) -> None:
        if cmd == CMD_NONE:
            # NOP: non-OK result "NOT SUPPORT FUNC", 16-byte payload.
            body = b"NOT SUPPORT FUNC"[:16].ljust(16, b"\x00")
            self._reply_queue.append(encode_frame(cmd | CMD_FLAG_DEV_TO_HOST, body, result=0))
        elif cmd == CMD_DEV_PROBE:
            self._reply_queue.append(
                self._reply(cmd, struct.pack("<QQ", self.out_chunk, self.in_chunk))
            )
        elif cmd == CMD_DEV_GET_INFO:
            bits = (
                (self.timeout_ms & 0xFFFFFFFF)
                | ((self.write_protect & 0xFF) << 32)
                | ((self.media_type & 0x7F) << 40)
                | ((1 if self.valid else 0) << 47)
            )
            self._reply_queue.append(
                self._reply(
                    cmd,
                    struct.pack("<QQQQ", self.capacity, self.block_size, self.erase_size, bits),
                )
            )
        elif cmd == CMD_REBOOT:
            # No reply — device reboots. Enqueue nothing so any read raises.
            return
        # Other opcodes intentionally unhandled in the Phase-1 mock.
