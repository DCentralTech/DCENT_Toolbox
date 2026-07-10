# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Passive parser for captured Stratum traffic.

Supports two log shapes:

1. **stratum_proxy.py textual log** — what `--log proxy.log` writes:
   ``[HH:MM:SS.xxx] >> MINER->POOL | <summary>`` plus, under
   ``--debug``, a ``  RAW: {"id":...,"method":...}`` line right after
   the summary.

2. **raw JSON-RPC stream** — one JSON object per line, no decoration.
   This is what you get from a plain ``tcpdump``-piped-to-file capture
   followed by ``tshark -Y "tcp.dstport==3333" -T fields -e
   tcp.payload`` or similar; or from saving each side's bytes verbatim.

The parser is intentionally tolerant — anything that *looks* like a
JSON object on its own line gets parsed; anything else is ignored.
``pcap`` (scapy) support is **best-effort**: when scapy is importable
and the file's magic indicates a libpcap or pcapng file, we try to
reassemble TCP payloads and parse newline-delimited JSON out of them.
When scapy is missing, pcap files fall through to a "treat each line
as text" path which usually produces nothing useful — but doesn't
crash.

This module is engine-only (pure stdlib + optional scapy). The
``dcent stratum tap`` / ``dcent stratum vbits-histogram`` CLI surfaces
wrap it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

# Header line emitted by stratum_proxy.py's ProxyLogger. We capture
# (timestamp, direction, summary). Direction is the literal
# "MINER->POOL" / "POOL->MINER" / "SYSTEM" string.
_LOG_HEADER_RE = re.compile(
    r"^\[(?P<ts>\d{2}:\d{2}:\d{2}\.\d+)\]\s+"
    r"(?:>>|<<)\s+"
    r"(?P<direction>MINER->POOL|POOL->MINER|SYSTEM)\s*\|\s*"
    r"(?P<summary>.*)$"
)
_LOG_RAW_RE = re.compile(r"^\s*RAW:\s*(?P<json>\{.*\})\s*$")


@dataclass
class StratumTapMessage:
    """A single parsed Stratum message lifted out of a capture.

    ``direction`` is one of ``"miner->pool"``, ``"pool->miner"``, or
    ``"unknown"`` when the source didn't carry a direction hint (raw
    JSON line, pcap stream we couldn't side-attribute).
    """

    direction: str
    raw_json: str
    parsed: Dict[str, Any] = field(default_factory=dict)
    timestamp: Optional[str] = None
    source_line: int = 0

    @property
    def method(self) -> Optional[str]:
        return self.parsed.get("method") if self.parsed else None

    @property
    def msg_id(self) -> Any:
        return self.parsed.get("id") if self.parsed else None

    @property
    def params(self) -> Any:
        return self.parsed.get("params") if self.parsed else None

    @property
    def is_submit(self) -> bool:
        return self.method == "mining.submit"

    @property
    def is_notify(self) -> bool:
        return self.method == "mining.notify"

    @property
    def is_configure(self) -> bool:
        return self.method == "mining.configure"


def _direction_label(raw: str) -> str:
    if raw == "MINER->POOL":
        return "miner->pool"
    if raw == "POOL->MINER":
        return "pool->miner"
    return "unknown"


def _try_parse_json(line: str) -> Optional[Dict[str, Any]]:
    """Best-effort JSON parse; returns None on any error."""
    line = line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    return obj


def iter_log_messages(lines: Iterable[str]) -> Iterator[StratumTapMessage]:
    """Yield :class:`StratumTapMessage` per parsed JSON-RPC line.

    The parser walks the input twice:

    1. If a line matches the stratum_proxy.py header format and the
       *next* line is a ``RAW: {...}`` payload, the two are paired —
       we get full direction + timestamp + parsed JSON.
    2. Otherwise, any standalone line that parses as a JSON object is
       yielded as a ``direction="unknown"`` message. This covers raw
       JSON-stream captures.
    """
    pending_header: Optional[Tuple[str, str, int]] = None  # (timestamp, direction, lineno)

    for lineno, raw_line in enumerate(lines, start=1):
        line = raw_line.rstrip("\r\n")

        # Pair pending header with this RAW line.
        if pending_header is not None:
            m_raw = _LOG_RAW_RE.match(line)
            if m_raw is not None:
                obj = _try_parse_json(m_raw.group("json"))
                ts, direction, header_lineno = pending_header
                pending_header = None
                if obj is not None:
                    yield StratumTapMessage(
                        direction=_direction_label(direction),
                        raw_json=m_raw.group("json"),
                        parsed=obj,
                        timestamp=ts,
                        source_line=header_lineno,
                    )
                continue
            # No RAW followed — drop pending and fall through to
            # parse THIS line normally.
            pending_header = None

        # Look for a new header line.
        m_hdr = _LOG_HEADER_RE.match(line)
        if m_hdr is not None:
            # Header alone (no debug mode). The summary string sometimes
            # contains the method name but never the params; we can't
            # synthesise a full message from it, so we hold the header
            # and look for an immediate RAW: companion.
            pending_header = (m_hdr.group("ts"), m_hdr.group("direction"), lineno)
            continue

        # Either a bare JSON line, or random log noise.
        obj = _try_parse_json(line)
        if obj is None:
            continue
        yield StratumTapMessage(
            direction="unknown",
            raw_json=line.strip(),
            parsed=obj,
            timestamp=None,
            source_line=lineno,
        )


def parse_log_file(path: Path) -> List[StratumTapMessage]:
    """Convenience: open a file and collect all parsed messages."""
    path = Path(path)
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            return list(iter_log_messages(f))
    except FileNotFoundError:
        return []


# ---------------------------------------------------------------------------
# Optional pcap support (scapy). Best-effort: if scapy isn't installed
# or the file isn't a recognised pcap, we fall back to text parsing.
# ---------------------------------------------------------------------------

_PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a")


def looks_like_pcap(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(4)
    except OSError:
        return False
    return head in _PCAP_MAGIC


def parse_pcap_file(path: Path) -> List[StratumTapMessage]:
    """Parse a libpcap/pcapng file via scapy, reassembling TCP payloads.

    Returns an empty list when scapy isn't available; callers should
    fall through to ``parse_log_file`` in that case.
    """
    try:
        from scapy.all import PcapReader, Raw, TCP  # type: ignore
    except Exception:
        return []

    messages: List[StratumTapMessage] = []
    # Reassemble TCP streams keyed by (src, sport, dst, dport).
    streams: Dict[Tuple[str, int, str, int], bytearray] = {}

    try:
        reader = PcapReader(str(path))
    except Exception:
        return []

    lineno = 0
    try:
        for pkt in reader:
            tcp = pkt.getlayer(TCP) if TCP in pkt else None
            raw = pkt.getlayer(Raw) if Raw in pkt else None
            if tcp is None or raw is None:
                continue
            ip_layer = pkt.payload
            src = getattr(ip_layer, "src", "?")
            dst = getattr(ip_layer, "dst", "?")
            sport = int(getattr(tcp, "sport", 0))
            dport = int(getattr(tcp, "dport", 0))
            key = (src, sport, dst, dport)
            buf = streams.setdefault(key, bytearray())
            buf.extend(bytes(raw.load))

            # Drain complete lines.
            while b"\n" in buf:
                idx = buf.index(b"\n")
                line = bytes(buf[:idx]).decode("utf-8", errors="replace").strip()
                del buf[: idx + 1]
                lineno += 1
                obj = _try_parse_json(line)
                if obj is None:
                    continue
                # Heuristic direction: Stratum pools typically run on
                # 3333 / 4444 / 21496 / common pool ports. If the
                # destination port is one of those, this is miner->pool.
                # We can't be more precise without knowing the user's
                # config.
                direction = "unknown"
                if dport in {3333, 4444, 21496, 8333}:
                    direction = "miner->pool"
                elif sport in {3333, 4444, 21496, 8333}:
                    direction = "pool->miner"
                messages.append(
                    StratumTapMessage(
                        direction=direction,
                        raw_json=line,
                        parsed=obj,
                        timestamp=None,
                        source_line=lineno,
                    )
                )
    finally:
        try:
            reader.close()
        except Exception:
            pass
    return messages


def parse_capture(path: Path) -> List[StratumTapMessage]:
    """Top-level: pcap if it looks like one, else log/text file."""
    path = Path(path)
    if looks_like_pcap(path):
        msgs = parse_pcap_file(path)
        if msgs:
            return msgs
        # Scapy missing or returned nothing — fall through.
    return parse_log_file(path)


__all__ = [
    "StratumTapMessage",
    "iter_log_messages",
    "parse_log_file",
    "parse_pcap_file",
    "parse_capture",
    "looks_like_pcap",
]
