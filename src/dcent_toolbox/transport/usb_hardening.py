# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""USB & UART transport hardening for multi-target sovereign flashing.

Provides three Torii- & Mujina-beating transport primitives that stay 100% pure,
injectable, and offline-testable without hardware or pyserial installed:

1. **Windows COM-to-USB descriptor enrichment** (:func:`enrich_windows_com_descriptors`):
   On Windows, ``serial.tools.list_ports`` frequently reports generic
   ``"Microsoft"`` / ``"USB Serial Device (COMx)"`` strings that hide the real
   ESP32-S3 / Bitaxe / NerdQAxe++ / FTDI / K230 identity. This helper reconciles
   Windows COM HWIDs (``USB\\VID_XXXX&PID_YYYY\\SERIAL`` / ``MI_NN``) against
   real USB device descriptors (from libusb/nusb/SetupAPI) and honest VID/PID
   identity tables while keeping the raw OS strings for auditability.

2. **Linux USB interface-number port sorting** (:func:`sort_linux_usb_ports`):
   Multi-interface USB bridges (FTDI FT2232/FT4232, CP2105, ESP32-S3 composite
   JTAG/CDC) can enumerate in nondeterministic ``/dev/ttyUSB*`` / ``/dev/ttyACM*``
   order across reboots. Sorting by parsed USB bus topology + ``bInterfaceNumber``
   guarantees stable channel assignment (e.g. JTAG vs console vs miner UART).

3. **3-second read-only UART console-peek ASIC classifier**
   (:func:`peek_uart_asic_classifier`):
   Before any flash action on a Bitaxe / NerdQAxe++ / ESP-Miner target, passively
   listens on the serial console for up to 3.0 seconds with ZERO TX writes and
   ZERO DTR/RTS reset toggling to classify the running board & ASIC chip
   (BM1370, BM1368, BM1366, BM1397) and firmware banner.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable, Iterable, Optional, Sequence

from dcent_toolbox.core.serial_discovery import SerialPortInfo


# Generic Windows driver strings that obscure real USB device identity.
GENERIC_WINDOWS_MANUFACTURERS: frozenset[str] = frozenset({
    "microsoft",
    "(standard port types)",
    "standard port types",
    "generic",
    "",
})

GENERIC_WINDOWS_DESCRIPTIONS: tuple[str, ...] = (
    "usb serial device",
    "communications port",
    "communication port",
    "usb serial port",
    "serial device",
)

# Known mining-hardware USB VID/PID identity hints (used ONLY as a clearly
# tagged fallback when OS/USB string descriptors are missing or generic).
KNOWN_MINER_USB_IDS: dict[tuple[int, int], tuple[str, str]] = {
    (0x303A, 0x1001): ("Espressif", "USB JTAG/serial debug unit (ESP32-S3)"),
    (0x303A, 0x0002): ("Espressif", "ESP32-S2 USB CDC"),
    (0x10C4, 0xEA60): ("Silicon Labs", "CP2102/CP210x USB-to-UART Bridge"),
    (0x10C4, 0xEA70): ("Silicon Labs", "CP2105 Dual USB-to-UART Bridge"),
    (0x1A86, 0x7523): ("WCH", "CH340 USB-to-Serial"),
    (0x1A86, 0x55D4): ("WCH", "CH9102 USB-to-Serial"),
    (0x0403, 0x6001): ("FTDI", "FT232R USB UART"),
    (0x0403, 0x6010): ("FTDI", "FT2232 Dual USB UART/JTAG"),
    (0x0403, 0x6011): ("FTDI", "FT4232 Quad USB UART"),
    (0x0403, 0x6014): ("FTDI", "FT232H Single HS USB UART/JTAG"),
    (0x0403, 0x6015): ("FTDI", "FT231X USB UART"),
    (0x29F1, 0x0230): ("Canaan / Kendryte", "K230 USB MaskROM / KBURN"),
}

_WIN_HWID_VID_PID_RE = re.compile(
    r"VID[_:]([0-9A-Fa-f]{4}).*?PID[_:]([0-9A-Fa-f]{4})",
    re.IGNORECASE,
)
_WIN_HWID_MI_RE = re.compile(r"MI_([0-9A-Fa-f]{2})", re.IGNORECASE)
_WIN_HWID_SER_RE = re.compile(r"SER=([^\s&\\]+)", re.IGNORECASE)
_WIN_PNP_SER_RE = re.compile(
    r"USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(?:&MI_[0-9A-Fa-f]{2})?\\([^\s&]+)",
    re.IGNORECASE,
)
_USB_LOC_RE = re.compile(
    r"(?:LOCATION=)?(\d+)-(\d+(?:\.\d+)*)(?::(\d+)\.(\d+))?",
    re.IGNORECASE,
)
_COM_NUM_RE = re.compile(r"COM(\d+)$", re.IGNORECASE)
_TTY_NUM_RE = re.compile(r"([a-zA-Z]+)(\d+)$")


@dataclass(frozen=True)
class UsbDeviceDescriptor:
    """Normalized USB device descriptor (from libusb/nusb/SetupAPI/sysfs)."""

    vid: int
    pid: int
    manufacturer: str = ""
    product: str = ""
    serial_number: str = ""
    bus_number: Optional[int] = None
    port_path: str = ""          # e.g. "1-2.3"
    interface_number: Optional[int] = None
    interface_name: str = ""

    @property
    def vid_pid(self) -> str:
        return f"{self.vid:04x}:{self.pid:04x}"


@dataclass(frozen=True)
class EnrichedSerialPort:
    """A serial port enriched with USB descriptor identity and interface number."""

    port: SerialPortInfo
    usb_interface_number: Optional[int] = None
    usb_location: str = ""
    descriptor_source: str = "os"   # "os" | "usb_descriptor" | "vid_pid_hint"
    raw_description: str = ""
    raw_manufacturer: Optional[str] = None
    interface_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        base = self.port.to_dict()
        base.update({
            "hwid": self.port.hwid,
            "usb_interface_number": self.usb_interface_number,
            "usb_location": self.usb_location,
            "descriptor_source": self.descriptor_source,
            "raw_description": self.raw_description,
            "raw_manufacturer": self.raw_manufacturer,
            "interface_name": self.interface_name,
        })
        return base


def parse_windows_hwid(hwid: str) -> dict[str, Any]:
    """Extract VID, PID, serial, location, and MI_xx interface from a Windows HWID."""
    text = hwid or ""
    vid: Optional[int] = None
    pid: Optional[int] = None
    m = _WIN_HWID_VID_PID_RE.search(text)
    if m:
        vid = int(m.group(1), 16)
        pid = int(m.group(2), 16)

    interface_number: Optional[int] = None
    mi = _WIN_HWID_MI_RE.search(text)
    if mi:
        interface_number = int(mi.group(1), 16)

    serial_number = ""
    sm = _WIN_HWID_SER_RE.search(text)
    if sm:
        serial_number = sm.group(1).strip()
    else:
        pm = _WIN_PNP_SER_RE.search(text)
        if pm:
            serial_number = pm.group(1).strip()

    location = ""
    lm = _USB_LOC_RE.search(text)
    if lm:
        bus, ports, cfg, iface = lm.groups()
        location = f"{bus}-{ports}"
        if cfg is not None and iface is not None:
            location = f"{location}:{cfg}.{iface}"
            if interface_number is None:
                interface_number = int(iface)

    return {
        "vid": vid,
        "pid": pid,
        "serial_number": serial_number,
        "interface_number": interface_number,
        "location": location,
    }


def is_generic_windows_label(description: str, manufacturer: Optional[str]) -> bool:
    """Return True when Windows replaced USB strings with generic Microsoft labels."""
    mfg = (manufacturer or "").strip().lower()
    desc = (description or "").strip().lower()
    if mfg in GENERIC_WINDOWS_MANUFACTURERS and (
        not desc or any(desc.startswith(prefix) for prefix in GENERIC_WINDOWS_DESCRIPTIONS)
    ):
        return True
    return any(desc.startswith(prefix) for prefix in GENERIC_WINDOWS_DESCRIPTIONS)


def enrich_windows_com_descriptors(
    ports: Sequence[SerialPortInfo],
    usb_descriptors: Sequence[UsbDeviceDescriptor] = (),
) -> list[EnrichedSerialPort]:
    """Enrich Windows COM ports using real USB descriptors (bypassing generic 'Microsoft' names).

    Matching priority:
    1. Exact ``(vid, pid, serial_number, interface_number)``
    2. Exact ``(vid, pid, serial_number)``
    3. Exact ``(vid, pid, port_path)``
    4. Unique ``(vid, pid)`` descriptor when unambiguous
    5. Built-in :data:`KNOWN_MINER_USB_IDS` hint (explicitly tagged ``vid_pid_hint``)
    """
    by_vp_ser_if: dict[tuple[int, int, str, int], UsbDeviceDescriptor] = {}
    by_vp_ser: dict[tuple[int, int, str], UsbDeviceDescriptor] = {}
    by_vp_loc: dict[tuple[int, int, str], UsbDeviceDescriptor] = {}
    by_vp: dict[tuple[int, int], list[UsbDeviceDescriptor]] = {}

    for desc in usb_descriptors:
        vp = (desc.vid, desc.pid)
        by_vp.setdefault(vp, []).append(desc)
        ser = (desc.serial_number or "").strip().lower()
        if ser:
            by_vp_ser.setdefault((desc.vid, desc.pid, ser), desc)
            if desc.interface_number is not None:
                by_vp_ser_if[(desc.vid, desc.pid, ser, desc.interface_number)] = desc
        if desc.port_path:
            by_vp_loc[(desc.vid, desc.pid, desc.port_path.strip().lower())] = desc

    enriched: list[EnrichedSerialPort] = []
    for port in ports:
        parsed = parse_windows_hwid(port.hwid)
        vid = port.vid if port.vid is not None else parsed["vid"]
        pid = port.pid if port.pid is not None else parsed["pid"]
        serial_num = (port.serial_number or parsed["serial_number"] or "").strip()
        iface = parsed["interface_number"]
        loc = parsed["location"]
        loc_base = loc.split(":", 1)[0].lower() if loc else ""

        matched: Optional[UsbDeviceDescriptor] = None
        if vid is not None and pid is not None:
            ser_l = serial_num.lower()
            if ser_l and iface is not None:
                matched = by_vp_ser_if.get((vid, pid, ser_l, iface))
            if matched is None and ser_l:
                matched = by_vp_ser.get((vid, pid, ser_l))
            if matched is None and loc_base:
                matched = by_vp_loc.get((vid, pid, loc_base))
            if matched is None:
                candidates = by_vp.get((vid, pid), [])
                if len(candidates) == 1:
                    matched = candidates[0]
                elif iface is not None:
                    iface_matches = [c for c in candidates if c.interface_number == iface]
                    if len(iface_matches) == 1:
                        matched = iface_matches[0]

        generic = is_generic_windows_label(port.description, port.manufacturer)
        source = "os"
        new_mfg = port.manufacturer
        new_prod = port.product
        new_desc = port.description
        new_ser = port.serial_number or (serial_num or None)
        iface_name = ""

        if matched is not None:
            source = "usb_descriptor"
            if matched.manufacturer and (generic or not new_mfg):
                new_mfg = matched.manufacturer
            if matched.product and (generic or not new_prod):
                new_prod = matched.product
            if matched.interface_number is not None and iface is None:
                iface = matched.interface_number
            if matched.interface_name:
                iface_name = matched.interface_name
            if matched.serial_number and not new_ser:
                new_ser = matched.serial_number
            if generic or not new_desc:
                parts = [p for p in (matched.manufacturer, matched.product, matched.interface_name) if p]
                if parts:
                    new_desc = f"{' '.join(parts)} ({port.device})"
        elif generic and vid is not None and pid is not None and (vid, pid) in KNOWN_MINER_USB_IDS:
            hint_mfg, hint_prod = KNOWN_MINER_USB_IDS[(vid, pid)]
            source = "vid_pid_hint"
            new_mfg = hint_mfg
            new_prod = hint_prod
            new_desc = f"{hint_mfg} {hint_prod} ({port.device})"

        updated_port = replace(
            port,
            vid=vid,
            pid=pid,
            manufacturer=new_mfg,
            product=new_prod,
            description=new_desc,
            serial_number=new_ser,
        )
        enriched.append(
            EnrichedSerialPort(
                port=updated_port,
                usb_interface_number=iface,
                usb_location=loc,
                descriptor_source=source,
                raw_description=port.description,
                raw_manufacturer=port.manufacturer,
                interface_name=iface_name,
            )
        )
    return enriched


def extract_usb_interface_number(
    port: SerialPortInfo,
    *,
    sysfs_root: Optional[Path] = None,
) -> Optional[int]:
    """Extract the USB ``bInterfaceNumber`` for a Linux/Windows serial port.

    Checks (in order):
    1. ``hwid`` ``LOCATION=<bus>-<ports>:<cfg>.<iface>`` or ``MI_<hex>``
    2. Optional Linux sysfs ``/sys/class/tty/<tty>/device/bInterfaceNumber``
    """
    parsed = parse_windows_hwid(port.hwid)
    if parsed["interface_number"] is not None:
        return int(parsed["interface_number"])

    if port.device.startswith("/dev/"):
        tty_name = Path(port.device).name
        root = sysfs_root if sysfs_root is not None else Path("/sys/class/tty")
        iface_file = root / tty_name / "device" / "bInterfaceNumber"
        try:
            if iface_file.is_file():
                raw = iface_file.read_text(encoding="utf-8", errors="ignore").strip()
                if raw:
                    return int(raw, 16)
        except (OSError, ValueError):
            pass
    return None


def parse_usb_topology_key(
    port: SerialPortInfo,
    *,
    sysfs_root: Optional[Path] = None,
) -> tuple[int, tuple[int, ...], int, int, str]:
    """Build a deterministic sort key using Linux USB topology + interface number.

    Order:
    1. USB bus number (ports with known USB topology sort before non-USB ports)
    2. Hub/port numeric path tuple (e.g. ``1-2.3`` -> ``(2, 3)``)
    3. USB ``bInterfaceNumber`` (e.g. ``0`` before ``1`` — guarantees JTAG/console order)
    4. Numeric device suffix (``ttyUSB2`` before ``ttyUSB10``, ``COM3`` before ``COM12``)
    5. Raw device path string tiebreaker
    """
    parsed = parse_windows_hwid(port.hwid)
    loc = parsed["location"]
    bus = 9999
    port_path: tuple[int, ...] = (9999,)
    if loc:
        m = _USB_LOC_RE.search(loc)
        if m:
            bus = int(m.group(1))
            port_path = tuple(int(part) for part in m.group(2).split("."))

    iface = extract_usb_interface_number(port, sysfs_root=sysfs_root)
    iface_key = iface if iface is not None else 9999

    dev_num = 9999
    cm = _COM_NUM_RE.search(port.device)
    if cm:
        dev_num = int(cm.group(1))
    else:
        tm = _TTY_NUM_RE.search(Path(port.device).name)
        if tm:
            dev_num = int(tm.group(2))

    return (bus, port_path, iface_key, dev_num, port.device)


def sort_linux_usb_ports(
    ports: Iterable[SerialPortInfo],
    *,
    sysfs_root: Optional[Path] = None,
) -> list[SerialPortInfo]:
    """Deterministically sort serial ports by USB topology and ``bInterfaceNumber``."""
    return sorted(ports, key=lambda p: parse_usb_topology_key(p, sysfs_root=sysfs_root))


# ---------------------------------------------------------------------------
# 3-second read-only UART console-peek ASIC classifier (Bitaxe / NerdQAxe++)
# ---------------------------------------------------------------------------

_SECRET_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(wifi[_\s-]*pass(?:word)?|psk|stratum[_\s-]*pass(?:word)?|password)\s*[:=]\s*[^\s,;\"']+"), r"\1=<REDACTED>"),
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s]+"), r"\1<REDACTED>"),
)

_BOARD_BANNER_RULES: tuple[tuple[re.Pattern[str], str, str, Optional[int]], ...] = (
    (re.compile(r"\bnerd\s*q\s*axe\s*\+\+|\bnerdqx\b", re.IGNORECASE), "nerdqaxe-plus-plus", "BM1370", 4),
    (re.compile(r"\bbitaxe\s+gamma\b|\b601\b.*\bbm1370\b|\bbm1370\b.*\bgamma\b", re.IGNORECASE), "bitaxe-gamma", "BM1370", 1),
    (re.compile(r"\bbitaxe\s+hex\s+supra\b|\bsuprahex\b|\bhex.*bm1368\b", re.IGNORECASE), "bitaxe-hex-supra", "BM1368", 6),
    (re.compile(r"\bbitaxe\s+hex\s+ultra\b|\bbitaxe\s+hex\b|\bhex.*bm1366\b", re.IGNORECASE), "bitaxe-hex", "BM1366", 6),
    (re.compile(r"\bbitaxe\s+supra\b", re.IGNORECASE), "bitaxe-supra", "BM1368", 1),
    (re.compile(r"\bbitaxe\s+ultra\b", re.IGNORECASE), "bitaxe-ultra", "BM1366", 1),
    (re.compile(r"\bbitaxe\s+max\b", re.IGNORECASE), "bitaxe-max", "BM1397", 1),
    (re.compile(r"\bnerdaxe\b", re.IGNORECASE), "nerdaxe", "BM1366", 1),
)

_ASIC_TOKEN_RULES: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\bBM1370\b", re.IGNORECASE), "BM1370", "bitaxe-gamma"),
    (re.compile(r"\bBM1368\b", re.IGNORECASE), "BM1368", "bitaxe-supra"),
    (re.compile(r"\bBM1366\b", re.IGNORECASE), "BM1366", "bitaxe-ultra"),
    (re.compile(r"\bBM1397\b", re.IGNORECASE), "BM1397", "bitaxe-max"),
)

_FW_BANNER_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bdcent[_\s-]*axe\b|\bdcent[_\s-]*os\b", re.IGNORECASE), "DCENT_axe"),
    (re.compile(r"\baxeos\b|\besp-miner\b", re.IGNORECASE), "AxeOS / ESP-Miner"),
    (re.compile(r"\bmujina\b", re.IGNORECASE), "Mujina"),
)

_CHIP_COUNT_RE = re.compile(
    r"(?:asic[_\s-]*count|found\s+|detected\s+)(\d{1,2})\s*(?:x\s*)?(?:bm13\d{2}|asics?|chips?)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class UartConsolePeekResult:
    """Passive, strictly read-only UART console classification result."""

    port: str
    baudrate: int
    duration_s: float
    elapsed_s: float
    bytes_read: int
    read_only: bool = True
    tx_bytes_written: int = 0
    classified_board: Optional[str] = None
    asic_model: Optional[str] = None
    firmware_hint: Optional[str] = None
    chip_count_hint: Optional[int] = None
    confidence: str = "none"         # "high" | "medium" | "low" | "none"
    evidence: tuple[str, ...] = ()
    raw_excerpt: str = ""
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "baudrate": self.baudrate,
            "duration_s": self.duration_s,
            "elapsed_s": round(self.elapsed_s, 3),
            "bytes_read": self.bytes_read,
            "read_only": self.read_only,
            "tx_bytes_written": self.tx_bytes_written,
            "classified_board": self.classified_board,
            "asic_model": self.asic_model,
            "firmware_hint": self.firmware_hint,
            "chip_count_hint": self.chip_count_hint,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "raw_excerpt": self.raw_excerpt,
            "error": self.error,
        }


def _redact_console_excerpt(text: str, max_chars: int = 1200) -> str:
    cleaned = "".join(ch if (ch.isprintable() or ch in "\n\r\t") else " " for ch in text)
    for pattern, repl in _SECRET_REDACTION_PATTERNS:
        cleaned = pattern.sub(repl, cleaned)
    cleaned = cleaned.strip()
    if len(cleaned) > max_chars:
        cleaned = cleaned[:max_chars] + "…[truncated]"
    return cleaned


def classify_uart_console_banner(
    raw_text: str,
    *,
    port: str = "",
    baudrate: int = 115200,
    duration_s: float = 3.0,
    elapsed_s: float = 0.0,
) -> UartConsolePeekResult:
    """Classify a Bitaxe / NerdQAxe++ target from passively captured UART text."""
    text = raw_text or ""
    evidence: list[str] = []
    board: Optional[str] = None
    asic: Optional[str] = None
    chip_count: Optional[int] = None
    fw_hint: Optional[str] = None

    for pattern, fw_name in _FW_BANNER_RULES:
        m = pattern.search(text)
        if m:
            fw_hint = fw_name
            evidence.append(f"firmware_banner:{m.group(0).strip()}")
            break

    cm = _CHIP_COUNT_RE.search(text)
    if cm:
        chip_count = int(cm.group(1))
        evidence.append(f"chip_count:{chip_count}")

    for pattern, b_name, a_name, default_count in _BOARD_BANNER_RULES:
        m = pattern.search(text)
        if m:
            board = b_name
            asic = a_name
            if chip_count is None:
                chip_count = default_count
            evidence.append(f"board_banner:{m.group(0).strip()}")
            break

    for pattern, a_name, fallback_board in _ASIC_TOKEN_RULES:
        m = pattern.search(text)
        if m:
            asic = a_name
            evidence.append(f"asic_token:{m.group(0).strip()}")
            if board is None:
                if a_name == "BM1370" and chip_count is not None and chip_count >= 4:
                    board = "nerdqaxe-plus-plus"
                elif a_name == "BM1368" and chip_count == 6:
                    board = "bitaxe-hex-supra"
                elif a_name == "BM1366" and chip_count == 6:
                    board = "bitaxe-hex"
                else:
                    board = fallback_board
            break

    if board and asic and any(e.startswith("board_banner:") for e in evidence):
        confidence = "high"
    elif board and asic:
        confidence = "medium"
    elif fw_hint:
        confidence = "low"
    else:
        confidence = "none"

    return UartConsolePeekResult(
        port=port,
        baudrate=baudrate,
        duration_s=duration_s,
        elapsed_s=elapsed_s,
        bytes_read=len(text.encode("utf-8", errors="replace")),
        read_only=True,
        tx_bytes_written=0,
        classified_board=board,
        asic_model=asic,
        firmware_hint=fw_hint,
        chip_count_hint=chip_count,
        confidence=confidence,
        evidence=tuple(evidence),
        raw_excerpt=_redact_console_excerpt(text),
    )


def peek_uart_asic_classifier(
    port: str,
    *,
    baudrate: int = 115200,
    duration_s: float = 3.0,
    read_fn: Optional[Callable[[float], bytes]] = None,
    monotonic_fn: Callable[[], float] = time.monotonic,
) -> UartConsolePeekResult:
    """Passively peek a Bitaxe/NerdQAxe++ UART console for up to 3 seconds (READ-ONLY).

    Guarantees:
    - Never writes a single TX byte (``tx_bytes_written == 0``).
    - Never toggles DTR/RTS (avoids accidental ESP32 bootloader reset).
    - Stops early once a high-confidence board + ASIC classification is seen.
    - Degrades cleanly with an honest error if pyserial is unavailable or port cannot open.
    """
    clamped = max(0.1, min(10.0, float(duration_s)))
    start = monotonic_fn()
    deadline = start + clamped
    buf = bytearray()

    if read_fn is not None:
        while True:
            remaining = deadline - monotonic_fn()
            if remaining <= 0:
                break
            chunk = read_fn(min(0.25, remaining))
            if chunk:
                buf.extend(chunk)
                prelim = classify_uart_console_banner(
                    buf.decode("utf-8", errors="replace"),
                    port=port,
                    baudrate=baudrate,
                    duration_s=clamped,
                    elapsed_s=max(0.0, monotonic_fn() - start),
                )
                if prelim.confidence == "high":
                    return prelim
            else:
                break
        return classify_uart_console_banner(
            buf.decode("utf-8", errors="replace"),
            port=port,
            baudrate=baudrate,
            duration_s=clamped,
            elapsed_s=max(0.0, monotonic_fn() - start),
        )

    try:
        import serial  # type: ignore
    except ImportError:
        return UartConsolePeekResult(
            port=port,
            baudrate=baudrate,
            duration_s=clamped,
            elapsed_s=0.0,
            bytes_read=0,
            read_only=True,
            tx_bytes_written=0,
            error="pyserial is not installed; passive UART console peek unavailable",
        )

    ser = None
    try:
        ser = serial.Serial()
        ser.port = port
        ser.baudrate = baudrate
        ser.timeout = 0.25
        ser.rtscts = False
        ser.dsrdtr = False
        ser.xonxoff = False
        # Explicitly keep DTR/RTS de-asserted before open so ESP32 does not reset.
        ser.dtr = False
        ser.rts = False
        ser.open()

        while True:
            remaining = deadline - monotonic_fn()
            if remaining <= 0:
                break
            chunk = ser.read(min(1024, max(1, getattr(ser, "in_waiting", 0) or 256)))
            if chunk:
                buf.extend(chunk)
                prelim = classify_uart_console_banner(
                    buf.decode("utf-8", errors="replace"),
                    port=port,
                    baudrate=baudrate,
                    duration_s=clamped,
                    elapsed_s=max(0.0, monotonic_fn() - start),
                )
                if prelim.confidence == "high":
                    return prelim
    except Exception as exc:  # noqa: BLE001
        return UartConsolePeekResult(
            port=port,
            baudrate=baudrate,
            duration_s=clamped,
            elapsed_s=max(0.0, monotonic_fn() - start),
            bytes_read=len(buf),
            read_only=True,
            tx_bytes_written=0,
            raw_excerpt=_redact_console_excerpt(buf.decode("utf-8", errors="replace")),
            error=f"Passive UART peek failed on {port}: {exc}",
        )
    finally:
        if ser is not None:
            try:
                ser.close()
            except Exception:  # noqa: BLE001
                pass

    return classify_uart_console_banner(
        buf.decode("utf-8", errors="replace"),
        port=port,
        baudrate=baudrate,
        duration_s=clamped,
        elapsed_s=max(0.0, monotonic_fn() - start),
    )
