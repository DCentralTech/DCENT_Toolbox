# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
#
# ---------------------------------------------------------------------------
# Canaan K230 "KBURN" USB flash transport — Phases 1-4 (transport + flash ops)
#
# The KBURN wire protocol (60-byte frame, EP0 vendor requests, opcode set,
# KDIMG container) is Canaan's own OPEN protocol, published under the MIT
# license as `kendryte/k230_flash_py` (© 2025 Canaan INC). The protocol
# constants and framing logic below are a clean Python port of that MIT source
# and carry Canaan's MIT notice. This D-Central implementation as a whole is
# distributed under GPL-3.0-only (MIT is GPL-compatible; the MIT attribution
# above is preserved per the port).
#
# Wire format: Canaan `k230_flash` MIT sources (usb_utils.py, burners.py);
# cross-verified in D-Central's 2026-07-16 protocol RE (internal record).
# ---------------------------------------------------------------------------

"""pyusb-based KBURN transport for the Canaan K230 (Avalon Nano 3s / Avalon Q).

Phases 1-4 of the port plan: the 60-byte frame codec, ``send_cmd`` with reply
validation, the EP0 vendor control-transfer helpers, the read-only device
operations (``detect_mode`` / ``probe`` / ``get_info``), the BROM loader
upload (``upload_loader`` / ``wait_for_reenum``), and the destructive flash
operations (``erase`` / ``write_image`` / ``reboot``). The write path follows
the vendor anti-brick rules exactly: full-range UBI erase, block-aligned
write offsets, terminating zero-length packet on chunk-multiple streams, and
the WRITE-DONE completion packet always consumed.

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
import time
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


# On Windows there is no system libusb-1.0.dll on PATH, so pyusb's default
# ctypes lookup fails ("No backend available"); libusb-package (the [k230]
# extra) ships the DLL and its own locator. Linux/macOS keep the default.
_USB_BACKEND = None
_USB_BACKEND_RESOLVED = False


def _get_backend() -> object:
    global _USB_BACKEND, _USB_BACKEND_RESOLVED
    if not _USB_BACKEND_RESOLVED:
        _USB_BACKEND_RESOLVED = True
        try:
            import libusb_package  # type: ignore
            import usb.backend.libusb1 as _libusb1  # type: ignore

            _USB_BACKEND = _libusb1.get_backend(
                find_library=libusb_package.find_library
            )
        except ImportError:
            _USB_BACKEND = None
    return _USB_BACKEND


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
CMD_READ_LBA = 0x23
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

# Data-partition fallback (anti-brick): older images omit the data_ubi
# partition; the flasher erases the persistent-data region explicitly so a
# stale volume cannot corrupt a fresh install.
DATA_PART_OFFSET = 0x0C800000
DATA_PART_ERASE = 0x03800000

# Timeouts (ms).
EP0_TIMEOUT_MS = 1000
WRITE_TIMEOUT_MS = 1000
DEFAULT_REPLY_TIMEOUT_MS = 8000
# Long-budget operations: a full-range partition erase (up to 56 MiB) and the
# post-stream on-device NAND commit ("WRITE DONE") are the two slow steps in a
# flash — the vendor tool budgets 60 s for each.
ERASE_ACK_TIMEOUT_MS = 60_000
WRITE_DONE_TIMEOUT_MS = 60_000
# READ_LBA is intentionally bounded here.  The official C++ implementation
# accepts arbitrary lengths, but this transport surface is for admission
# fingerprints and small verification windows, not whole-device backups.
READ_CHUNK_TIMEOUT_MS = 10_000
MAX_READ_LBA_BYTES = 256 * 1024
# Post-REBOOT settle before the caller closes the handle (vendor: sleep 2 s).
REBOOT_SETTLE_S = 2.0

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
    "MAX_READ_LBA_BYTES",
    "REBOOT_MARK",
    "LOADER_ADDRESS",
    "K230Error",
    "K230DependencyError",
    "K230DeviceNotFoundError",
    "K230ProtocolError",
    "K230TopologyError",
    "K230DeviceInfo",
    "K230UsbTopology",
    "K230Kburn",
    "encode_frame",
    "decode_frame",
    "usb_topology_for_device",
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


class K230TopologyError(K230Error):
    """Raised when a destructive USB target cannot be followed unambiguously."""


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


@dataclass(frozen=True)
class K230UsbTopology:
    """Stable physical USB location used across BROM re-enumeration.

    USB addresses are deliberately excluded because they change when the
    volatile storage loader starts. This is physical-port continuity for a
    trusted flash process, not cryptographic device identity.
    """

    bus: int
    port_numbers: tuple[int, ...]

    @property
    def port_path(self) -> str:
        ports = ".".join(str(item) for item in self.port_numbers)
        return f"bus-{self.bus}-port-{ports}"


def usb_topology_for_device(dev: object) -> Optional[K230UsbTopology]:
    """Return a stable bus/port path, or ``None`` when the backend lacks it."""

    try:
        bus = getattr(dev, "bus", None)
        raw_ports = getattr(dev, "port_numbers", None)
    except (AttributeError, TypeError, ValueError, NotImplementedError, _USBError):
        return None
    if type(bus) is not int or bus < 0 or raw_ports is None:
        return None
    try:
        ports = tuple(raw_ports)
    except (TypeError, ValueError):
        return None
    if not ports or any(type(item) is not int or item <= 0 for item in ports):
        return None
    return K230UsbTopology(bus=bus, port_numbers=ports)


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
        self._unique_selection_topology: Optional[K230UsbTopology] = None

    # ---- acquisition -------------------------------------------------------

    def find(
        self, *, require_unique: bool = False, require_topology: bool = False
    ) -> object:
        """Locate a K230 via pyusb.

        Read-only callers retain the historical first-match behavior. A
        destructive caller must set both flags so multiple attached K230s or a
        backend without stable physical-port data fail closed before USB open.
        """
        self._unique_selection_topology = None
        if not HAVE_PYUSB:
            raise K230DependencyError(
                "pyusb is not installed. Install the K230 extra: "
                "pip install 'dcent-toolbox[k230]'"
            )
        if require_unique or require_topology:
            devices = list(
                _usb_core.find(
                    find_all=True,
                    idVendor=K230_VID,
                    idProduct=K230_PID,
                    backend=_get_backend(),
                )
            )
            if require_unique and len(devices) != 1:
                raise K230TopologyError(
                    "destructive K230 selection requires exactly one attached "
                    f"{K230_VID:#06x}:{K230_PID:#06x} device; found {len(devices)}"
                )
            dev = devices[0] if devices else None
        else:
            dev = _usb_core.find(
                idVendor=K230_VID,
                idProduct=K230_PID,
                backend=_get_backend(),
            )
        if dev is None:
            raise K230DeviceNotFoundError(
                f"No K230 ({K230_VID:#06x}:{K230_PID:#06x}) found in BOOT mode. "
                "Hold the recovery button by the USB-C port, plug the A-to-A "
                "cable, power on, release after ~2 s."
            )
        if require_topology and usb_topology_for_device(dev) is None:
            raise K230TopologyError(
                "destructive K230 selection requires stable USB bus + port_numbers "
                "topology; the active backend did not provide it"
            )
        self.dev = dev
        if require_unique and require_topology:
            self._unique_selection_topology = usb_topology_for_device(dev)
        return dev

    def require_usb_topology(self) -> K230UsbTopology:
        """Return this handle's stable physical location or fail closed."""

        if self.dev is None:
            raise K230Error("no device; call find() or inject a dev first")
        topology = usb_topology_for_device(self.dev)
        if topology is None:
            raise K230TopologyError(
                "destructive K230 operation requires stable USB bus + "
                "port_numbers topology"
            )
        return topology

    def require_unique_usb_selection(self) -> K230UsbTopology:
        """Require strict selection provenance and one matching live K230."""

        topology = self.require_usb_topology()
        if self._unique_selection_topology != topology:
            raise K230TopologyError(
                "K230 handle lacks a current strict unique/topology selection receipt"
            )
        if not HAVE_PYUSB:
            raise K230DependencyError(
                "strict K230 selection revalidation requires pyusb ([k230] extra)"
            )
        devices = list(
            _usb_core.find(
                find_all=True,
                idVendor=K230_VID,
                idProduct=K230_PID,
                backend=_get_backend(),
            )
        )
        if len(devices) != 1:
            raise K230TopologyError(
                "strict K230 selection revalidation requires exactly one attached "
                f"device; found {len(devices)}"
            )
        observed = usb_topology_for_device(devices[0])
        if observed != topology:
            raise K230TopologyError(
                "strict K230 selection revalidation changed physical USB topology"
            )
        return topology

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

    def read_lba(self, offset: int, size: int, on_chunk=None) -> bytes:
        """Read one bounded, block-aligned NAND window through the loader.

        This is the exact READ_LBA sequence implemented by Canaan's official
        ``k230_flash`` C++ source (``kburn_read_start/chunk/end`` at commit
        ``4298a100fee3fe9fa4a4704d330409a2b539e34a``):

        * send ``CMD_READ_LBA`` with ``<QQ> = (offset, size)`` and no command
          ACK;
        * receive the requested bytes in ``CMD_READ_LBA_CHUNK | 0x8000``
          packets, each carrying a 6-byte header followed by raw data;
        * consume one final 60-byte ``READ_LBA_CHUNK`` completion packet.

        The upstream C++ wrapper rounds non-aligned sizes while allocating the
        caller's unrounded size.  Rather than reproduce that ambiguous buffer
        behavior, this API fails closed unless both offset and size align to
        the block size reported by ``DEV_GET_INFO``.  Call :meth:`probe` and
        :meth:`get_info` first.  A single call is capped at
        :data:`MAX_READ_LBA_BYTES`; whole-device backup needs a separately
        reviewed streaming API.
        """
        self._require_open()
        if self.capacity <= 0:
            raise K230ProtocolError("READ_LBA requires DEV_GET_INFO first (capacity is unknown)")
        if offset < 0 or size <= 0:
            raise K230ProtocolError(
                f"READ_LBA requires offset >= 0 and size > 0 (got {offset}, {size})"
            )
        if size > MAX_READ_LBA_BYTES:
            raise K230ProtocolError(
                f"READ_LBA size {size} exceeds bounded maximum {MAX_READ_LBA_BYTES} bytes"
            )
        if offset % self.block_size or size % self.block_size:
            raise K230ProtocolError(
                f"READ_LBA range {offset:#x}+{size:#x} is not aligned to "
                f"block_size {self.block_size}"
            )
        if offset + size > self.capacity:
            raise K230ProtocolError(
                f"READ_LBA range {offset:#x}..{offset + size:#x} exceeds "
                f"capacity {self.capacity:#x}"
            )
        if self.in_chunk <= 0 or self.in_chunk > 0xFFFF:
            raise K230ProtocolError(
                f"DEV_PROBE returned invalid READ_LBA in_chunk {self.in_chunk}; "
                "wire data_size is uint16"
            )

        self.nop()
        self.send_cmd(CMD_READ_LBA, struct.pack("<QQ", offset, size), expect=0)

        out = bytearray()
        while len(out) < size:
            expected = min(self.in_chunk, size - len(out))
            out.extend(self._read_lba_chunk(expected))
            if on_chunk is not None:
                on_chunk(len(out), size)
        self._read_lba_completion()
        return bytes(out)

    def _read_lba_chunk(self, expected: int) -> bytes:
        """Read and validate one variable-length READ_LBA data packet."""
        try:
            raw = bytes(
                self.dev.read(
                    self.ep_in,
                    HEADER_SIZE + expected,
                    timeout=READ_CHUNK_TIMEOUT_MS,
                )
            )
        except _USBError as exc:
            raise K230ProtocolError(
                f"READ_LBA chunk read failed while expecting {expected} bytes: {exc}"
            ) from exc
        rcmd, rres, rsz, data = decode_frame(raw)
        expected_cmd = CMD_READ_LBA_CHUNK | CMD_FLAG_DEV_TO_HOST
        if rcmd != expected_cmd:
            raise K230ProtocolError(
                f"READ_LBA chunk cmd mismatch: got {rcmd:#06x}, expected {expected_cmd:#06x}"
            )
        if rres != RESULT_OK:
            raise K230ProtocolError(f"READ_LBA chunk device error: result {rres:#06x}")
        if rsz != expected or len(raw) != HEADER_SIZE + expected:
            raise K230ProtocolError(
                f"READ_LBA chunk size mismatch: header={rsz}, "
                f"transfer={max(0, len(raw) - HEADER_SIZE)}, expected={expected}"
            )
        return data

    def _read_lba_completion(self) -> bytes:
        """Consume and validate the final fixed-size READ_LBA status packet."""
        try:
            raw = bytes(
                self.dev.read(
                    self.ep_in,
                    PACKET_SIZE,
                    timeout=READ_CHUNK_TIMEOUT_MS,
                )
            )
        except _USBError as exc:
            raise K230ProtocolError(f"READ_LBA completion read failed: {exc}") from exc
        if len(raw) != PACKET_SIZE:
            raise K230ProtocolError(
                f"READ_LBA completion transfer is {len(raw)} bytes; expected {PACKET_SIZE}"
            )
        rcmd, rres, rsz, data = decode_frame(raw)
        expected_cmd = CMD_READ_LBA_CHUNK | CMD_FLAG_DEV_TO_HOST
        if rcmd != expected_cmd:
            raise K230ProtocolError(
                f"READ_LBA completion cmd mismatch: got {rcmd:#06x}, expected {expected_cmd:#06x}"
            )
        if rres != RESULT_OK:
            raise K230ProtocolError(f"READ_LBA completion device error: result {rres:#06x}")
        if rsz > MAX_DATA_SIZE or len(raw) < HEADER_SIZE + rsz:
            raise K230ProtocolError(f"READ_LBA completion payload is malformed ({rsz} bytes)")
        return data

    # ---- Phase 2: BROM loader upload + re-enumeration ------------------------

    def upload_loader(self, loader: bytes, address: int = LOADER_ADDRESS) -> None:
        """Stream the SPI-NAND stage loader to SRAM and PROG_START it.

        Sequence (RE spec §2.2): EP0 ``SET_DATA_ADDRESS`` → loader bytes over
        bulk OUT in 1000-byte pages → EP0 ``PROG_START``. After PROG_START the
        BROM handle dies: the loader re-enumerates as a NEW ``29F1:0230``
        instance (bulk-OUT #2 instead of #1). The caller must discard this
        transport, re-:meth:`find`, build a fresh :class:`K230Kburn`,
        :meth:`open` it (endpoint re-discovery), and confirm
        ``detect_mode() == DEV_UBOOT`` before any storage command.
        """
        self._require_open()
        self.set_data_address(address)
        total = len(loader)
        for off in range(0, total, BROM_PAGE_SIZE):
            page = loader[off : off + BROM_PAGE_SIZE]
            written = self.dev.write(self.ep_out, page, timeout=WRITE_TIMEOUT_MS)
            if written != len(page):
                raise K230ProtocolError(
                    f"loader upload short write at {off:#x}: {written} != {len(page)}"
                )
        self.prog_start(address)

    def wait_for_reenum(
        self,
        timeout_s: float = 5.0,
        poll_s: float = 0.5,
        *,
        expected_topology: Optional[K230UsbTopology] = None,
        require_unique: bool = False,
    ) -> "K230Kburn":
        """Poll until the loader re-enumerates; return a FRESH open transport.

        pyusb-only (the mock path cannot re-enumerate — tests inject the new
        device directly). The returned instance has re-discovered endpoints
        and is verified to be in loader (``DEV_UBOOT``) mode. Destructive
        callers provide the pre-upload topology and require uniqueness; any
        second, foreign, swapped, or topology-less instance is rejected rather
        than guessed from the volatile USB address.
        """
        if not HAVE_PYUSB:
            raise K230DependencyError("wait_for_reenum requires pyusb ([k230] extra)")
        if expected_topology is not None and not isinstance(
            expected_topology, K230UsbTopology
        ):
            raise K230TopologyError("expected K230 USB topology has the wrong type")
        strict_topology = expected_topology is not None
        if strict_topology:
            require_unique = True
        deadline = time.monotonic() + timeout_s
        last_error: Optional[str] = None
        while time.monotonic() < deadline:
            try:
                if require_unique:
                    devices = list(
                        _usb_core.find(
                            find_all=True,
                            idVendor=K230_VID,
                            idProduct=K230_PID,
                            backend=_get_backend(),
                        )
                    )
                    if strict_topology and devices:
                        topologies = [usb_topology_for_device(item) for item in devices]
                        if any(item is None for item in topologies):
                            raise K230TopologyError(
                                "loader re-enumeration found a K230 without stable "
                                "USB topology"
                            )
                        foreign = [
                            item for item in topologies if item != expected_topology
                        ]
                        if foreign:
                            paths = ", ".join(item.port_path for item in foreign)
                            raise K230TopologyError(
                                "loader re-enumeration found a foreign/swapped K230 at "
                                f"{paths}; expected {expected_topology.port_path}"
                            )
                    if len(devices) > 1:
                        raise K230TopologyError(
                            "loader re-enumeration is ambiguous: multiple K230 "
                            "instances found"
                        )
                    dev = devices[0] if devices else None
                else:
                    dev = _usb_core.find(
                        idVendor=K230_VID,
                        idProduct=K230_PID,
                        backend=_get_backend(),
                    )
                if dev is not None:
                    if strict_topology:
                        observed_topology = usb_topology_for_device(dev)
                        if observed_topology != expected_topology:
                            raise K230TopologyError(
                                "loader re-enumeration physical USB topology changed"
                            )
                    fresh = K230Kburn(dev)
                    fresh.open()
                    if fresh.detect_mode() == DEV_UBOOT:
                        return fresh
            except K230TopologyError:
                raise
            except (K230Error, _USBError) as exc:
                # _USBError too: on Windows the WinUSB bind on the
                # re-enumerated instance completes asynchronously, so the
                # first open/control transfer can raise EACCES for a short
                # window — retry within the deadline instead of dying.
                last_error = str(exc)
            time.sleep(poll_s)
        detail = f" (last error: {last_error})" if last_error else ""
        raise K230Error(
            f"loader did not re-enumerate as {K230_VID:#06x}:{K230_PID:#06x} within "
            f"{timeout_s:.1f} s{detail}"
        )

    # ---- Phase 4: destructive flash operations -------------------------------

    def erase(self, offset: int, size: int) -> None:
        """``ERASE_LBA`` — full-range erase of ``[offset, offset+size)``.

        ANTI-BRICK: callers must always erase a partition's FULL declared
        range; a tail-only or partial UBI erase corrupts the UBI volume. The
        60 s ACK budget covers a 56 MiB erase block sequence.
        """
        self.nop()
        self.send_cmd(
            CMD_ERASE_LBA,
            struct.pack("<QQ", offset, size),
            expect=16,
            timeout=ERASE_ACK_TIMEOUT_MS,
        )

    def write_image(
        self, data: bytes, offset: int, on_chunk=None
    ) -> None:
        """Stream one partition image to NAND at ``offset`` (WRITE_LBA).

        Sequence (RE spec §4.3): offset must be ``block_size``-aligned → NOP →
        ``CMD_WRITE_LBA <QQQQ> = (offset, size, size, 0)`` (8-byte ACK) → bulk
        stream in ``out_chunk`` pieces → terminating zero-length packet exactly
        when the total is a chunk multiple → consume the WRITE-DONE completion
        packet so it cannot leak into the next command's reply.

        ``on_chunk(sent, total)`` (optional) mirrors USB bytes streamed — the
        honest progress metric: NAND commit happens after the stream (the
        WRITE-DONE wait), so 100 % here means "streamed", not "committed".
        """
        self._require_open()
        if offset % self.block_size:
            raise K230ProtocolError(
                f"write offset {offset:#x} not aligned to block_size {self.block_size}"
            )
        total = len(data)
        if total == 0:
            return
        self.nop()
        self.send_cmd(
            CMD_WRITE_LBA,
            struct.pack("<QQQQ", offset, total, total, 0),
            expect=8,
            timeout=ERASE_ACK_TIMEOUT_MS,
        )
        chunk = self.out_chunk
        sent = 0
        for off in range(0, total, chunk):
            piece = bytes(data[off : off + chunk])
            self.dev.write(self.ep_out, piece, timeout=WRITE_TIMEOUT_MS)
            sent += len(piece)
            if on_chunk is not None:
                on_chunk(sent, total)
        if total % chunk == 0:
            # Zero-length packet: tells the loader the bulk stream ended.
            self.dev.write(self.ep_out, b"", timeout=WRITE_TIMEOUT_MS)
        self._read_completion()

    def _read_completion(self):
        """Consume the post-stream WRITE-DONE packet (tolerant).

        The completion packet MUST be read before the next command or it sits
        in the IN buffer and gets picked up as a stray reply. A timeout is
        logged-and-proceed (vendor posture): the NOP ahead of the next command
        copes with a late/absent completion.
        """
        try:
            raw = bytes(
                self.dev.read(self.ep_in, PACKET_SIZE, timeout=WRITE_DONE_TIMEOUT_MS)
            )
            return decode_frame(raw)
        except _USBError:
            return None

    def reboot(self) -> None:
        """``REBOOT`` — reboot the device at the end of a flash.

        The device drops USB mid-command, so no reply is read (never-drain).
        A best-effort NOP first clears latent error state.
        """
        try:
            self.nop()
        except K230Error:
            pass
        self._require_open()
        self.send_cmd(CMD_REBOOT, struct.pack("<Q", REBOOT_MARK), expect=0)
        time.sleep(REBOOT_SETTLE_S)


# ---------------------------------------------------------------------------
# Read-only device enumeration (guarded)
# ---------------------------------------------------------------------------


def list_devices() -> list[dict]:
    """Enumerate ``29F1:0230`` devices via pyusb (read-only; no mode probe).

    Returns read-only discovery facts including the volatile address and, when
    the backend exposes it, the stable bus/port path. Empty when pyusb is absent
    or no device is present. Mode (BROM/loader) is determined by opening the
    device and calling :meth:`K230Kburn.detect_mode`, which is left to the caller.
    """
    if not HAVE_PYUSB:
        return []
    devices = []
    for dev in _usb_core.find(
        find_all=True, idVendor=K230_VID, idProduct=K230_PID, backend=_get_backend()
    ):
        topology = usb_topology_for_device(dev)
        devices.append(
            {
                "vid": f"0x{K230_VID:04X}",
                "pid": f"0x{K230_PID:04X}",
                "bus": getattr(dev, "bus", None),
                "address": getattr(dev, "address", None),
                "port_numbers": (
                    list(topology.port_numbers) if topology is not None else None
                ),
                "port_path": topology.port_path if topology is not None else None,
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
        nand_ranges: dict[int, bytes] | None = None,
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
        self.nand_ranges = {
            int(offset): bytes(data)
            for offset, data in (nand_ranges or {}).items()
        }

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
        # Phase-4 observability: full-range erases, completed NAND writes
        # (offset -> payload), and the REBOOT mark (None until reboot()).
        self.erases: list[tuple[int, int]] = []
        self.nand_writes: list[tuple[int, bytes]] = []
        self.nand_reads: list[tuple[int, int]] = []
        self.reboot_mark: Optional[int] = None
        self._pending_write: Optional[tuple[int, int]] = None
        self._write_buf = bytearray()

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
        elif len(data) == 0:
            # Zero-length packet: terminates a chunk-multiple bulk stream —
            # finalize any pending WRITE_LBA stream (the real loader commits
            # to NAND and emits WRITE DONE at this point).
            self._finalize_pending_write()
        else:
            # Raw bulk stream (loader pages / WRITE_LBA payload chunks).
            self.raw_writes.append(data)
            if self._pending_write is not None:
                self._write_buf.extend(data)
                self._maybe_finalize_pending_write()
        return len(data)

    # ---- pending WRITE_LBA stream tracking ----------------------------------

    def _maybe_finalize_pending_write(self) -> None:
        offset, expected = self._pending_write
        if len(self._write_buf) < expected:
            return
        # Exact-multiple totals end with a ZLP (handled in write()); a
        # non-multiple total is complete as soon as all bytes arrived.
        if expected % self.out_chunk != 0:
            self._finalize_pending_write()

    def _finalize_pending_write(self) -> None:
        if self._pending_write is None:
            return
        offset, expected = self._pending_write
        payload = bytes(self._write_buf[:expected])
        self.nand_writes.append((offset, payload))
        # Make committed writes visible to subsequent READ_LBA calls.  This is
        # intentionally updated only after the WRITE-DONE boundary, matching
        # the real loader's commit acknowledgement.
        self.nand_ranges[offset] = payload
        self._pending_write = None
        self._write_buf = bytearray()
        # WRITE DONE: the loader signals on-device NAND commit completion.
        self._reply_queue.append(
            encode_frame(CMD_WRITE_LBA | CMD_FLAG_DEV_TO_HOST, b"\x00" * 8)
        )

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
        elif cmd == CMD_ERASE_LBA:
            offset, size = struct.unpack("<QQ", payload)
            self.erases.append((offset, size))
            self._erase_nand_range(offset, size)
            self._reply_queue.append(self._reply(cmd, b"\x00" * 16))
        elif cmd == CMD_WRITE_LBA:
            offset, size, _size2, _flags = struct.unpack("<QQQQ", payload)
            self._pending_write = (offset, size)
            self._write_buf = bytearray()
            self._reply_queue.append(self._reply(cmd, b"\x00" * 8))
        elif cmd == CMD_READ_LBA:
            offset, size = struct.unpack("<QQ", payload)
            self.nand_reads.append((offset, size))
            body = self._read_nand_range(offset, size)
            for chunk_offset in range(0, size, self.in_chunk):
                chunk = body[chunk_offset : chunk_offset + self.in_chunk]
                reply_cmd = CMD_READ_LBA_CHUNK | CMD_FLAG_DEV_TO_HOST
                if cmd in self.mismatch_cmds:
                    reply_cmd ^= 0x0001
                result = 0 if cmd in self.bad_result_cmds else RESULT_OK
                self._reply_queue.append(struct.pack("<HHH", reply_cmd, result, len(chunk)) + chunk)
            self._reply_queue.append(
                encode_frame(
                    CMD_READ_LBA_CHUNK | CMD_FLAG_DEV_TO_HOST,
                    b"READ DONE",
                    result=RESULT_OK,
                )
            )
        elif cmd == CMD_REBOOT:
            # No reply — device reboots. Enqueue nothing so any read raises.
            (mark,) = struct.unpack("<Q", payload)
            self.reboot_mark = mark
            return

    def _read_nand_range(self, offset: int, size: int) -> bytes:
        """Materialize one sparse mock NAND range (unmapped bytes are 0xFF)."""
        out = bytearray(b"\xff" * size)
        end = offset + size
        for range_offset, data in self.nand_ranges.items():
            range_end = range_offset + len(data)
            start = max(offset, range_offset)
            stop = min(end, range_end)
            if start >= stop:
                continue
            out[start - offset : stop - offset] = data[start - range_offset : stop - range_offset]
        return bytes(out)

    def _erase_nand_range(self, offset: int, size: int) -> None:
        """Apply an erase to sparse mock NAND while preserving outside bytes."""

        erase_end = offset + size
        retained: dict[int, bytes] = {}
        for range_offset, data in self.nand_ranges.items():
            range_end = range_offset + len(data)
            if range_end <= offset or range_offset >= erase_end:
                retained[range_offset] = data
                continue
            if range_offset < offset:
                retained[range_offset] = data[: offset - range_offset]
            if range_end > erase_end:
                retained[erase_end] = data[erase_end - range_offset :]
        self.nand_ranges = retained
