# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BIP320 version-rolling histogram for captured Stratum submits.

Closes RE Round 10 item **R10-4**: the AM3 BB lab unit BIP320 version-bits
distribution. Same engine works for any BM1362-family chip
(lab unit BB, lab unit XIL, `.135` AML) where the chip rolls the 16-bit
BIP320 field (positions 13..28, mask ``0x1FFFE000``) regardless of
pool negotiation.

Parses captured ``mining.submit`` messages, extracts the 6th
``params`` element (the BIP320 ``vbits`` hex string per Stratum V1 +
BIP310 + BIP320), masks to the rolling field, and builds a histogram
plus delta (Hamming-weight) and base-version histograms.

Output formats:

* :func:`format_ascii_histogram` — bar chart, fixed-width, terminal-safe.
* :func:`histogram_to_json` — structured JSON (consumable by tests
  and downstream tools).
* :func:`histogram_to_csv` — flat CSV (consumable by spreadsheets).

This module is engine-only. ``dcent stratum vbits-histogram`` is the
CLI surface in :mod:`dcent_toolbox.cli.commands.stratum`.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple

from dcent_toolbox.core.stratum.proxy import BIP320_MASK
from dcent_toolbox.core.stratum.tap import StratumTapMessage


def _extract_vbits_hex(msg: StratumTapMessage) -> Optional[str]:
    """Return the BIP320 ``vbits`` hex string from a ``mining.submit``.

    Per Stratum V1 + BIP310 + BIP320, ``params`` is:

        [worker_name, job_id, extranonce2, ntime, nonce, version_bits]

    The 6th element is optional and only present when version rolling
    was negotiated. We return None when:

    * the message is not ``mining.submit``,
    * params is missing / wrong shape,
    * params has fewer than 6 elements (no version rolling).
    """
    if not msg.is_submit:
        return None
    params = msg.params
    if not isinstance(params, list) or len(params) < 6:
        return None
    raw = params[5]
    if not isinstance(raw, str):
        return None
    return raw


def parse_vbits(raw_hex: str) -> Optional[int]:
    """Parse a vbits hex string to int. Returns None on failure.

    Tolerates leading ``0x`` and odd capitalisation. Stratum spec
    says the field is an 8-char hex string but some miners send
    longer or shorter.
    """
    s = raw_hex.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if not s:
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None


@dataclass
class VbitsHistogram:
    """Distribution of BIP320 version-rolling bits over a capture.

    The histogram has three flavours:

    * :attr:`full` — raw vbits values (full 32-bit version_bits param).
    * :attr:`masked` — vbits AND BIP320_MASK (just the rolling field).
    * :attr:`popcount` — Hamming weight of the masked field. Spreads
      out very evenly across active mining; a chip-bug or zero-roll
      bug shows up as a giant spike at 0.

    :attr:`total_submits` is every ``mining.submit`` we saw (including
    pre-v-rolling miners that don't send a 6th param).
    :attr:`with_vbits` is the subset that had a parseable 6th param.
    """

    full: Counter = field(default_factory=Counter)
    masked: Counter = field(default_factory=Counter)
    popcount: Counter = field(default_factory=Counter)
    total_submits: int = 0
    with_vbits: int = 0
    workers: Counter = field(default_factory=Counter)
    job_ids: Counter = field(default_factory=Counter)
    unparseable_vbits: int = 0
    bip320_mask: int = BIP320_MASK

    def add_message(self, msg: StratumTapMessage) -> None:
        if not msg.is_submit:
            return
        self.total_submits += 1
        params = msg.params
        if isinstance(params, list) and len(params) >= 2:
            if isinstance(params[0], str):
                self.workers[params[0]] += 1
            if isinstance(params[1], str):
                self.job_ids[params[1]] += 1
        raw = _extract_vbits_hex(msg)
        if raw is None:
            return
        val = parse_vbits(raw)
        if val is None:
            self.unparseable_vbits += 1
            return
        self.with_vbits += 1
        self.full[val] += 1
        masked = val & self.bip320_mask
        self.masked[masked] += 1
        # Hamming weight of the masked field.
        self.popcount[bin(masked).count("1")] += 1

    @property
    def unique_vbits(self) -> int:
        return len(self.full)

    @property
    def unique_masked(self) -> int:
        return len(self.masked)

    def top_full(self, n: int = 20) -> List[Tuple[int, int]]:
        return self.full.most_common(n)

    def top_masked(self, n: int = 20) -> List[Tuple[int, int]]:
        return self.masked.most_common(n)


def build_histogram(messages: Iterable[StratumTapMessage]) -> VbitsHistogram:
    """Build a :class:`VbitsHistogram` from a stream of parsed messages.

    Most callers will get ``messages`` from
    :func:`dcent_toolbox.core.stratum.tap.parse_log_file` or
    :func:`parse_capture`.
    """
    hist = VbitsHistogram()
    for msg in messages:
        hist.add_message(msg)
    return hist


def format_ascii_histogram(
    hist: VbitsHistogram,
    *,
    top_n: int = 16,
    bar_width: int = 50,
) -> str:
    """Render the histogram as an ASCII bar chart.

    Three sections:

    1. Summary header (total submits, with_vbits, unique masked).
    2. Top-N masked vbits bar chart.
    3. Hamming-weight distribution (helps spot the lab unit chip-bug
       hypothesis where the rolled field is always zero).
    """
    lines: List[str] = []
    lines.append("=== BIP320 vbits histogram ===")
    lines.append(f"total mining.submit messages : {hist.total_submits}")
    lines.append(f"  with v-rolling params      : {hist.with_vbits}")
    lines.append(f"  unparseable vbits          : {hist.unparseable_vbits}")
    lines.append(f"  unique masked vbits        : {hist.unique_masked}")
    lines.append(f"  BIP320 mask                : 0x{hist.bip320_mask:08x}")
    lines.append(f"  unique workers             : {len(hist.workers)}")
    lines.append(f"  unique job_ids             : {len(hist.job_ids)}")
    lines.append("")

    if hist.with_vbits == 0:
        lines.append("(no version-rolling submits to plot)")
        return "\n".join(lines)

    # Section: top-N masked vbits values.
    lines.append(f"Top {top_n} masked vbits (mask=0x{hist.bip320_mask:08x}):")
    top = hist.top_masked(top_n)
    max_count = max(c for _, c in top) if top else 1
    for val, count in top:
        bar_len = int(round(bar_width * count / max_count)) if max_count else 0
        bar = "#" * bar_len if bar_len > 0 else ""
        pct = (count / hist.with_vbits) * 100.0 if hist.with_vbits else 0.0
        lines.append(f"  0x{val:08x}  {count:6d}  {pct:5.1f}%  {bar}")
    lines.append("")

    # Section: Hamming-weight (popcount) histogram of the masked field.
    # Empty rows (zero counts) are skipped for compactness.
    if hist.popcount:
        lines.append("Hamming weight of masked field (popcount distribution):")
        max_w = max(hist.popcount)
        max_w_count = max(hist.popcount.values()) if hist.popcount else 1
        for w in range(max_w + 1):
            count = hist.popcount.get(w, 0)
            if count == 0:
                continue
            bar_len = int(round(bar_width * count / max_w_count)) if max_w_count else 0
            bar = "#" * bar_len if bar_len > 0 else ""
            pct = (count / hist.with_vbits) * 100.0 if hist.with_vbits else 0.0
            lines.append(f"  weight={w:>2}  {count:6d}  {pct:5.1f}%  {bar}")

    return "\n".join(lines)


def histogram_to_json(hist: VbitsHistogram) -> Dict[str, Any]:
    """Return a JSON-serialisable dict (caller can ``json.dumps`` it)."""
    return {
        "total_submits": hist.total_submits,
        "with_vbits": hist.with_vbits,
        "unparseable_vbits": hist.unparseable_vbits,
        "unique_full_vbits": hist.unique_vbits,
        "unique_masked_vbits": hist.unique_masked,
        "bip320_mask": f"0x{hist.bip320_mask:08x}",
        "workers": dict(hist.workers),
        "job_ids_seen": len(hist.job_ids),
        "full": [
            {"vbits": f"0x{v:08x}", "count": c} for v, c in sorted(hist.full.items())
        ],
        "masked": [
            {"masked_vbits": f"0x{v:08x}", "count": c}
            for v, c in sorted(hist.masked.items())
        ],
        "popcount": [
            {"weight": w, "count": c} for w, c in sorted(hist.popcount.items())
        ],
    }


def histogram_to_csv(hist: VbitsHistogram) -> str:
    """Return CSV text with one row per masked-vbits bucket.

    Header: ``masked_vbits_hex,count,pct,popcount``. We use the
    masked field because that's the BIP320 rolling field — the full
    32-bit version_bits field carries the base version too, which is
    less useful for the distribution we care about.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["masked_vbits_hex", "count", "pct", "popcount"])
    if hist.with_vbits > 0:
        for val, count in sorted(hist.masked.items(), key=lambda x: -x[1]):
            pct = (count / hist.with_vbits) * 100.0
            writer.writerow(
                [
                    f"0x{val:08x}",
                    count,
                    f"{pct:.3f}",
                    bin(val).count("1"),
                ]
            )
    return buf.getvalue()


__all__ = [
    "VbitsHistogram",
    "build_histogram",
    "format_ascii_histogram",
    "histogram_to_csv",
    "histogram_to_json",
    "parse_vbits",
]
