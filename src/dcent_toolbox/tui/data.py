# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Data model and mock data source for the TUI.

This module defines the typed dataclasses that the TUI screens consume,
a :class:`MinerDataSource` Protocol that real backends can implement
later, and a :class:`MockDataSource` that ticks fake hashrate / shares /
log lines so the layout has something to render.

Logic is a direct port of the JS ``state`` object + ``tickStats`` +
``tickLog`` + ``LOG_LINES`` generators from ``dcent_toolbox.html``.
Random jitter values mirror the HTML magic numbers so the visual
cadence matches the keygen reference.

Nothing in this module touches the network. ``MockDataSource`` is the
only implementation shipped today; the FX/audio/banner agents do not
own it.
"""

from __future__ import annotations

import random
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable, Protocol

from rich.text import Text


# ---------------------------------------------------------------------------
# Typed records
# ---------------------------------------------------------------------------


# Firmware-type value (FirmwareType.value / MinerMake.value-ish strings) →
# the OS label shown in the DEVICES table. BitAxe-class boards run
# ESP-Miner / AxeOS (or our DCENT_axe fork); Antminers run stock Bitmain,
# BraiinsOS, LuxOS, VNish or DCENT_OS. Unknown / not-yet-fingerprinted → "—".
_OS_LABELS: dict[str, str] = {
    "stock": "Bitmain",
    "stock_bitmain": "Bitmain",
    "braiinsos": "BraiinsOS",
    "luxos": "LuxOS",
    "vnish": "VNish",
    "dcentos": "DCENT_OS",
    "dcent_os": "DCENT_OS",
    "bitaxe": "ESP-Miner",
    "axeos": "ESP-Miner",
    "dcentaxe": "DCENT_axe",
    "dcent_axe": "DCENT_axe",
    "stock_whatsminer": "MicroBT",
    "stock_canaan": "Canaan",
}


def os_label(firmware: str | None) -> str:
    """Map a firmware-type string to its DEVICES-table OS label."""
    if not firmware:
        return "—"
    return _OS_LABELS.get(str(firmware).strip().lower(), "—")


@dataclass
class Miner:
    """One row in the DEVICES table."""

    slot: int
    name: str
    hashrate_ths: float
    temp_c: int
    utilization: int          # 0..100
    mining: bool
    firmware: str = "unknown"  # FirmwareType.value, e.g. "braiinsos" / "bitaxe"

    @property
    def status_label(self) -> str:
        return "[MINING]" if self.mining else "[IDLE  ]"

    @property
    def os_label(self) -> str:
        """Human OS label for the DEVICES table (e.g. "BraiinsOS")."""
        return os_label(self.firmware)

    def utilization_bar(self, width: int = 10) -> str:
        """ASCII utilization bar of the given total width."""
        filled = max(0, min(width, round(self.utilization * width / 100)))
        return "█" * filled + "░" * (width - filled)


@dataclass
class PoolInfo:
    """Static-ish pool metadata shown in the POOL box."""

    host: str = "btc.pool.dcentral"
    worker: str = "rig01.dcentral"
    wallet: str = "bc1q...own-your-keys...HODL"
    wallet_hidden: bool = True
    difficulty: str = "16.42T"
    latency_ms: int = 23


@dataclass
class Stats:
    """Live mining stats shown in the STATS box."""

    hashrate_ths: float = 285.4
    accepted: int = 4823
    rejected: int = 14
    block_height: int = 872341
    revenue_per_day_usd: float = 42.18

    @property
    def accepted_pct(self) -> float:
        total = self.accepted + self.rejected
        return 100.0 * self.accepted / total if total else 100.0

    @property
    def rejected_pct(self) -> float:
        total = self.accepted + self.rejected
        return 100.0 * self.rejected / total if total else 0.0


# --- THE DROP: kind-aware log colouring + non-color status glyph -----------
#
# The pool-accepted share is the signature demoscene+mining moment (the
# "drop"). `LogLine.kind` is no longer a TODO: ``render()`` returns a
# kind-aware Rich ``Text`` so an accepted share *looks* like the drop.
#
# The leading ``▲`` on an accepted line is the **non-color status signal**
# (folded V1-D a11y: status must not be color-only). The ``▲`` token
# already exists upstream in the mock ``big_accept`` / ``pool_ack``
# generators and in live-source accepted lines — it used to be discarded
# by the flat-string ``render()``. We stop discarding it: every accepted
# line is prefixed with ``▲ `` regardless of whether the upstream text
# already carried one (deduplicated so we never show ``▲ ▲``).
#
# Hex matches the keygen palette (tui.tcss): accepted = bright magenta
# ``#ff2bd6``; error = red; info = dim grey ``#5a6a72`` (unchanged from
# the old flat look — existing callers see no visual change).
_ACCEPTED_HEX = "#ff2bd6"
_ERROR_HEX = "red"
_INFO_HEX = "#5a6a72"
_ACCEPT_GLYPH = "▲"  # ▲ — the non-color accepted-share status token

# REJECTED — the non-celebratory counterpart. A pool-rejected share is
# a real, visible event but it is NOT "the drop": no copper-flash, no
# chiptune sting (operator decision, load-bearing). It gets its own
# distinct non-color glyph (``✕``) + a muted red so a sighted operator
# can tell a rejected share from an accepted one at a glance, and the
# glyph carries the signal for the color-blind / no-color path.
_REJECTED_HEX = "#c14545"  # muted red — distinct from bright accepted magenta
_REJECT_GLYPH = "✕"  # ✕ — the non-color rejected-share status token

# Substrings (case-insensitive on text) that mark a line as an
# accepted-share "drop" even when ``kind`` was never set to
# ``"accepted"`` upstream. Mirrors the classifier the fleet-map
# accepted-share pipeline already uses (``_drain_accepted_share_events``)
# so the main screen and the fleet map agree on what "the drop" is.
_ACCEPTED_TEXT_MARKERS = ("accepted", _ACCEPT_GLYPH)


def _kind_is_accepted(kind: str, text: str) -> bool:
    """True when this line is a pool-accepted-share "drop".

    Accepted iff ``kind == "accepted"`` OR the rendered text carries the
    upstream accepted marker (``▲`` glyph or the word "accepted"). This
    is the single source of truth shared by ``LogLine.render`` and BOTH
    DROP triggers (``main.py::_drain_accepted_drop`` and
    ``fleet_map.py::_drain_accepted_share_events``) so the colour/glyph
    and the flash/sting fire on exactly the same set of lines — there is
    no second, divergent classifier.

    ``kind == "rejected"`` is hard-excluded FIRST: a rejected share is a
    real event but it is explicitly NOT the drop (no sting, no flash —
    operator decision). The kind check wins over the text fallback so a
    structured rejected line can never accidentally fire THE DROP even
    if its text were to contain the lexeme.
    """
    if kind == "rejected":
        return False
    if kind == "accepted":
        return True
    low = text.lower()
    if _ACCEPT_GLYPH in text:
        return True
    return "accepted" in low


def _kind_is_rejected(kind: str, text: str) -> bool:
    """True when this line is a pool-rejected-share event.

    Kind-first (``kind == "rejected"``). There is intentionally NO
    free-text fallback: the only producer is the structured
    ``LiveMinerDataSource`` rejected line. This keeps a hashrate /
    summary line that merely contains the word "rejected" from picking
    up the rejected glyph, and — critically — a rejected line is never
    routed through any accepted (sting/flash) path. Visual-only.
    """
    return kind == "rejected"


@dataclass
class LogLine:
    """One line in the LIVE OUTPUT scrolling buffer.

    ``kind`` is consumed by :meth:`render` (no longer "reserved"):
    ``"accepted"`` → bright-magenta + leading ``▲`` glyph (THE DROP +
    non-color a11y signal), ``"rejected"`` → muted red + leading ``✕``
    glyph (a real, visible event but **silent** — no sting/flash),
    ``"error"`` → red, anything else → dim. A line whose *text* carries
    the ``▲`` / "accepted" marker is also treated as accepted even if
    ``kind`` was left ``"info"`` upstream (the mock generators do
    exactly that — the ``▲`` token used to be discarded; it no longer
    is). ``"rejected"`` is kind-only with no text fallback so it can
    never collide with the accepted path.
    """

    timestamp: str
    text: str
    # "accepted" / "rejected" / "error" / "info" — drives kind-aware
    # colour + glyph. "rejected" is visual-only (never a sting/flash).
    kind: str = "info"

    @property
    def is_accepted(self) -> bool:
        """True when this line is a pool-accepted-share "drop".

        False for ``kind="rejected"`` — a rejected share is never the
        drop (no sting, no flash; operator decision).
        """
        return _kind_is_accepted(self.kind, self.text)

    @property
    def is_rejected(self) -> bool:
        """True when this line is a pool-rejected-share event.

        Visual-only signal: render-path consumers use this to pick the
        ``✕`` glyph / muted-red colour. It is deliberately decoupled
        from :pyattr:`is_accepted` so nothing routes a rejected line
        into a sting/flash hook.
        """
        return _kind_is_rejected(self.kind, self.text)

    def render(self) -> Text:
        """Return a kind-aware Rich :class:`~rich.text.Text`.

        * accepted → bright magenta, bold, prefixed with ``▲ `` (the
          non-color status token; deduplicated if the upstream text
          already starts with ``▲``).
        * rejected → muted red, bold, prefixed with ``✕ `` (a distinct
          non-color status token; **visual-only** — this branch never
          triggers a sting/flash, those are driven off
          :pyattr:`is_accepted` which is False here).
        * error → red.
        * info / anything else → dim grey (visually identical to the
          old flat string for existing callers — colour, not motion).

        Callers that need a plain ``str`` (no markup, no glyph) should
        use :meth:`render_plain` instead — do NOT ``str()`` the Text.
        """
        if self.is_accepted:
            body = self.text.lstrip()
            # Dedup: never render "▲ ▲ ACCEPTED ▲".
            if body.startswith(_ACCEPT_GLYPH):
                body = body[len(_ACCEPT_GLYPH):].lstrip()
            t = Text(f"{self.timestamp} ", style=_INFO_HEX)
            t.append(f"{_ACCEPT_GLYPH} ", style=f"bold {_ACCEPTED_HEX}")
            t.append(body, style=f"bold {_ACCEPTED_HEX}")
            return t
        if self.is_rejected:
            body = self.text.lstrip()
            # Dedup the rejected glyph the same way the accepted path
            # does, so a producer that already prefixed ``✕`` is fine.
            if body.startswith(_REJECT_GLYPH):
                body = body[len(_REJECT_GLYPH):].lstrip()
            t = Text(f"{self.timestamp} ", style=_INFO_HEX)
            t.append(f"{_REJECT_GLYPH} ", style=f"bold {_REJECTED_HEX}")
            t.append(body, style=f"bold {_REJECTED_HEX}")
            return t
        if self.kind == "error":
            t = Text(f"{self.timestamp} ", style=_INFO_HEX)
            t.append(self.text, style=_ERROR_HEX)
            return t
        # info (default) — dim, no glyph, no behaviour change.
        return Text(f"{self.timestamp} {self.text}", style=_INFO_HEX)

    def render_plain(self) -> str:
        """Plain ``[HH:MM:SS] text`` string — markup/glyph free.

        The pre-DROP ``render()`` return value, kept as a stable escape
        hatch for any caller (or test) that needs a bare string. The
        accepted glyph is intentionally NOT added here so non-TUI
        consumers (logs, JSON, copy-paste) stay clean.
        """
        return f"{self.timestamp} {self.text}"


# ---------------------------------------------------------------------------
# Protocol — real backends will implement this later
# ---------------------------------------------------------------------------


class MinerDataSource(Protocol):
    """Read-only Protocol the TUI screens consume.

    A real backend will eventually scan/poll actual miners. For now the
    only implementation is :class:`MockDataSource`, which is driven by
    Textual ``set_interval`` callbacks from the main screen.
    """

    def pool(self) -> PoolInfo: ...

    def stats(self) -> Stats: ...

    def devices(self) -> list[Miner]: ...

    def log_lines(self) -> list[LogLine]: ...

    def greetz(self) -> str: ...

    def greetz_window(self, width: int) -> str: ...

    # Tick methods — main screen calls these from set_interval.
    def tick_stats(self) -> None: ...

    def tick_log(self) -> None: ...

    def tick_greetz(self) -> None: ...


# ---------------------------------------------------------------------------
# Mock data — ports the JS ``state`` + ``tickStats`` + ``tickLog`` + LOG_LINES
# ---------------------------------------------------------------------------


def _ts(now: datetime | None = None) -> str:
    """Format ``[HH:MM:SS]`` (matches JS ``ts()``)."""
    d = now or datetime.now()
    return f"[{d.hour:02d}:{d.minute:02d}:{d.second:02d}]"


def _nonce() -> str:
    """Random 32-bit hex nonce, zero-padded (matches JS NONCE)."""
    return "0x" + f"{random.randrange(0, 0x1_0000_0000):08x}"


_RIGS = ("rig01.dcentral", "rig02.dcentral", "rig03.dcentral", "rig04.dcentral")
_VENDORS = ("Antminer", "WhatsMiner", "Avalon", "Canaan")


def _default_log_generators(state: "MockDataSource") -> list[Callable[[], str]]:
    """The LOG_LINES bank from the HTML, ported as zero-arg callables.

    Each returns the raw ``[HH:MM:SS] text`` string; styling tags from
    the HTML are dropped — the FX engine layer can re-apply colour later
    using LogLine.kind hints. We keep wording, jitter ranges and random
    distributions identical to the JS originals.
    """

    def accepted_share() -> str:
        worker = random.choice(_RIGS)
        return (
            f"{_ts()} accepted share #{state._stats.accepted} "
            f"diff=16T worker={worker}"
        )

    def hashing_nonce() -> str:
        return f"{_ts()} hashing nonce={_nonce()}..."

    def big_accept() -> str:
        sats = f"{random.randrange(0, 10_000):04d}"
        return f"{_ts()} ▲ ACCEPTED ▲ +0.0000{sats} BTC"

    def probe_antminer() -> str:
        host = random.randrange(1, 255)
        return f"{_ts()} probing target Antminer S19j Pro @ 10.0.0.{host}"

    def exploit_ok() -> str:
        return f"{_ts()} DEMO · simulated unlock check · no device contacted"

    def flashing() -> str:
        return f"{_ts()} flashing braiins-os ▰▰▰▰▰▰▰░░░ 70%"

    def pool_ack() -> str:
        return f"{_ts()} ▲ ACCEPTED ▲ pool ack diff=16T"

    def solo_search() -> str:
        return (
            f"{_ts()} solo block search · "
            f"height={state._stats.block_height + 1} · nonce={_nonce()}"
        )

    def pwned() -> str:
        return f"{_ts()} DEMO · {random.choice(_VENDORS)} simulated event · no device contacted"

    def stratum_reconnect() -> str:
        latency = 20 + random.random() * 10
        return f"{_ts()} stratum reconnect ok · latency={latency:.0f}ms"

    def greetz() -> str:
        return f"{_ts()} greetz to opensourceminers everywhere"

    def hashing_target() -> str:
        return (
            f"{_ts()} hashing nonce={_nonce()}... "
            f"diff target=0x00000000ffff..."
        )

    return [
        accepted_share, hashing_nonce, big_accept, probe_antminer,
        exploit_ok, flashing, pool_ack, solo_search, pwned,
        stratum_reconnect, greetz, hashing_target,
    ]


class MockDataSource:
    """Deterministically-seeded mock that ticks like the HTML demo.

    All ticks are driven externally by Textual ``set_interval`` — there
    are no threads here. ``rng`` is seedable so tests can be reproducible.
    """

    LOG_BUFFER_SIZE: int = 5
    HASHRATE_BASE: float = 285.4
    HASHRATE_JITTER: float = 12.0

    def __init__(self, seed: int | None = None) -> None:
        # Independent RNG so tests can drive deterministic ticks without
        # leaking into the global random module.
        self._rng = random.Random(seed) if seed is not None else random
        self._pool = PoolInfo()
        self._stats = Stats()
        self._devices: list[Miner] = [
            Miner(0, "S19 XP Hydro",   255.0, 62, 77, True,  "dcentos"),
            Miner(1, "Antminer S21",   200.0, 58, 88, True,  "braiinsos"),
            Miner(2, "Antminer S19j",  138.0, 71, 94, True,  "vnish"),
            Miner(3, "BitAxe Gamma",     1.2, 59, 52, False, "bitaxe"),
        ]
        self._log: deque[LogLine] = deque(maxlen=self.LOG_BUFFER_SIZE)
        # Seed the buffer with the same starter lines the HTML uses.
        for line in (
            "dcent_toolbox started · waiting for shares...",
            "connected to stratum+tcp://btc.pool.dcentral:3333",
            "subscribed · extranonce1=0x7f3a82bc",
            "authorized worker rig01.dcentral",
            "mining...",
        ):
            self._log.append(LogLine(timestamp="[--:--:--]", text=line))
        self._greetz_pos = 0
        self._log_generators = _default_log_generators(self)

    # --- read-only accessors ----------------------------------------------

    def pool(self) -> PoolInfo:
        return self._pool

    def stats(self) -> Stats:
        return self._stats

    def devices(self) -> list[Miner]:
        return list(self._devices)

    def log_lines(self) -> list[LogLine]:
        return list(self._log)

    def greetz(self) -> str:
        from .assets.logo import GREETZ_TEXT  # local to avoid cycles
        return GREETZ_TEXT

    def greetz_window(self, width: int) -> str:
        """Return ``width`` chars starting at the current scroll position.

        Mirrors the JS ``greetzFrame`` — wraps around with modulo.
        """
        from .assets.logo import GREETZ_TEXT
        t = GREETZ_TEXT
        n = len(t)
        return "".join(t[(self._greetz_pos + i) % n] for i in range(width))

    # --- tick callbacks ---------------------------------------------------

    def tick_stats(self) -> None:
        """Mirror JS ``tickStats``: ±2% wiggle + share count drift."""
        wiggle = self._rng.random() - 0.5
        self._stats.hashrate_ths = round(
            self.HASHRATE_BASE + wiggle * self.HASHRATE_JITTER, 1
        )
        if self._rng.random() < 0.55:
            self._stats.accepted += 1
        if self._rng.random() < 0.04:
            self._stats.rejected += 1
        if self._rng.random() < 0.01:
            self._stats.block_height += 1

    def tick_log(self) -> None:
        """Append a fresh LIVE OUTPUT line; the deque trims to LOG_BUFFER_SIZE."""
        gen = self._rng.choice(self._log_generators)
        rendered = gen()
        # gen() returns ``[HH:MM:SS] body``; split timestamp from body.
        if rendered.startswith("[") and "] " in rendered:
            ts, body = rendered.split("] ", 1)
            self._log.append(LogLine(timestamp=ts + "]", text=body))
        else:
            self._log.append(LogLine(timestamp=_ts(), text=rendered))

    def tick_greetz(self) -> None:
        """Advance scroll position by 1 char (matches 110ms HTML interval)."""
        from .assets.logo import GREETZ_TEXT
        self._greetz_pos = (self._greetz_pos + 1) % len(GREETZ_TEXT)

    def next_log_delay_ms(self) -> int:
        """Jittered 700-2500 ms interval, matching JS ``scheduleLog``."""
        return int(700 + self._rng.random() * 1800)


__all__ = [
    "Miner",
    "PoolInfo",
    "Stats",
    "LogLine",
    "MinerDataSource",
    "MockDataSource",
    # THE DROP helpers — shared accepted-share classification so the
    # main screen, fleet map and tests all agree on "what is the drop".
    # ``_kind_is_rejected`` is the silent visual-only counterpart.
    "_kind_is_accepted",
    "_kind_is_rejected",
]
