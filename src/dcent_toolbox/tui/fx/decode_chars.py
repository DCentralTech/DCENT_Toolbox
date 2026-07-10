# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Rolling-cipher "decode" reveal effect — keygen-style LOGO unmask.

Inspired by the classic demoscene / cracktro intro where the title
"materialises" out of a stream of cycling hex/symbol characters. Each
output character starts as a random member of ``charset`` and locks
into its final value after ``ticks_per_char`` ticks (jittered slightly
per-character so the lock-in cascades visually).

Public surface:

* :class:`DecodeChars` — Textual :class:`Static` widget driven by a
  ~50 ms timer (~20 fps). Renders the cipher stream until every
  visible character has locked into ``target_text``, then emits
  :class:`DecodeComplete` and stops the timer.
* :func:`decode_text` — pure-Python iterator yielding successive
  intermediate frames. Used by unit tests and any caller that wants
  the effect without Textual.
* :class:`DecodeComplete` — :class:`~textual.message.Message` posted
  when the reveal finishes (or, in ``fx=False`` mode, immediately on
  mount).

Design notes:

* The widget pre-randomises a per-character "lock tick" between
  ``1`` and ``ticks_per_char`` so the reveal cascades naturally
  rather than every char locking at the same time.
* Rich markup in the source ``target_text`` is preserved in the
  *final* render (``fx=False`` mode and after lock-in) but stripped
  to plain text while the cipher animates. This keeps the cipher
  effect from clobbering colour spans mid-animation.
* The widget is safe to instantiate without a running Textual app
  for unit tests; ``on_mount`` is the only entry point that touches
  the event loop.
"""

from __future__ import annotations

import random
import re
from typing import Iterator, List, Optional

from textual.message import Message
from textual.reactive import reactive
from textual.widgets import Static


# Default cipher alphabet — hex digits plus a few cracktro punctuation
# glyphs. Mirrors the dcent_toolbox.html keygen reference reveal.
DEFAULT_CHARSET: str = "0123456789abcdefABCDEF*#@"

# Default ticks-per-character before lock-in. Keep within [8, 20] per
# spec; the gentle-vibe contract is preserved. 12 ticks at the default
# 50 ms timer ≈ 600 ms per character (with cascade variance).
DEFAULT_TICKS_PER_CHAR: int = 12

# Timer interval. ~20 fps is smooth enough for the cipher animation
# without being expensive — each tick re-renders a Rich Text of
# bounded width.
TICK_INTERVAL_S: float = 0.05

# Rich-markup stripper used to compute the plain-text length when
# `target_text` carries `[bright_green]...[/]` spans. Used only to
# build the lock-tick table; the final render uses the raw markup.
_RICH_MARKUP_RE = re.compile(r"\[/?[^\]]*\]")


def _plain_length(text: str) -> int:
    """Return the visual length of ``text`` after stripping Rich markup."""
    return len(_RICH_MARKUP_RE.sub("", text))


def decode_text(
    target_text: str,
    ticks_per_char: int = DEFAULT_TICKS_PER_CHAR,
    charset: str = DEFAULT_CHARSET,
    *,
    seed: Optional[int] = None,
) -> Iterator[str]:
    """Yield intermediate cipher frames until ``target_text`` is revealed.

    This is the headless / testable form of the effect. It produces a
    sequence of strings; the final string equals ``target_text`` with
    any Rich markup stripped (the caller is responsible for re-applying
    markup if they need styled output).

    Parameters
    ----------
    target_text
        The string to reveal. Rich markup tags are stripped for the
        purpose of plain-text reveal but the final yielded frame
        equals the stripped source. Multi-line text is allowed;
        newlines pass through unrevealed (they're not part of the
        per-character lock table).
    ticks_per_char
        Maximum number of ticks before each character locks. Each
        character picks a random lock-tick in ``[1, ticks_per_char]``
        so the reveal cascades.
    charset
        The alphabet of cipher glyphs cycled through pre-lock.
    seed
        Optional RNG seed for deterministic test output.

    Yields
    ------
    str
        Each successive intermediate frame, ending with the fully
        revealed plain-text.
    """
    if ticks_per_char < 1:
        ticks_per_char = 1
    plain = _RICH_MARKUP_RE.sub("", target_text)
    if not plain:
        yield ""
        return

    rng = random.Random(seed)

    # Per-character lock tick. Newlines lock at tick 0 (they're already
    # "revealed" in the visual sense).
    lock_ticks: List[int] = []
    for ch in plain:
        if ch == "\n" or ch == " ":
            lock_ticks.append(0)
        else:
            lock_ticks.append(rng.randint(1, ticks_per_char))

    max_lock = max(lock_ticks) if lock_ticks else 0
    if not charset:
        charset = DEFAULT_CHARSET

    # Frame 0: all-cipher (except newlines / spaces).
    for tick in range(max_lock + 1):
        frame_chars: List[str] = []
        for ch, lock in zip(plain, lock_ticks):
            if ch == "\n":
                frame_chars.append("\n")
            elif tick >= lock:
                frame_chars.append(ch)
            else:
                frame_chars.append(charset[rng.randrange(len(charset))])
        yield "".join(frame_chars)


class DecodeComplete(Message):
    """Posted by :class:`DecodeChars` when the reveal finishes."""

    bubble = True


class DecodeChars(Static):
    """Textual widget that animates a cipher reveal over a target string.

    Mount one of these wherever you want the LOGO (or any other text)
    to materialise out of a hex/symbol cipher. The widget self-times:
    on mount it kicks off a ~20 fps timer, cycles each character
    through ``charset`` for a randomised number of ticks, locks them
    in one by one, and emits :class:`DecodeComplete` once every char
    is revealed.

    Parameters
    ----------
    target_text
        The string the reveal converges on. Rich markup is preserved
        for the final render; the cipher stream uses plain glyphs
        only.
    ticks_per_char
        Max ticks before any single character locks (each char picks
        a random lock-tick in ``[1, ticks_per_char]``). Must stay in
        ``[8, 20]`` per the gentle-vibe contract. Defaults to 12.
    charset
        Alphabet of cipher glyphs cycled pre-lock.
    fx
        When ``False``, skip the animation entirely and render
        ``target_text`` immediately (with Rich markup intact). Used
        by ``--no-fx`` and the test harness.
    """

    DEFAULT_CSS = """
    DecodeChars {
        height: auto;
        width: auto;
        content-align: center middle;
    }
    """

    target_text: reactive[str] = reactive("", layout=False)

    can_focus = False

    def __init__(
        self,
        target_text: str,
        *,
        ticks_per_char: int = DEFAULT_TICKS_PER_CHAR,
        charset: str = DEFAULT_CHARSET,
        fx: bool = True,
        seed: Optional[int] = None,
        scanlines_on_complete: bool = False,
        id: Optional[str] = None,  # noqa: A002
        classes: Optional[str] = None,
    ) -> None:
        # Clamp ticks_per_char to [8, 20] — the gentle-vibe contract.
        clamped = max(8, min(20, int(ticks_per_char)))
        self._ticks_per_char = clamped
        self._charset = charset or DEFAULT_CHARSET
        self._fx = fx
        # Opt-in CRT scanline dim on the final settled frame only —
        # decorative ASCII art benefits visually; operator text would
        # lose legibility, so this is gated and only the boot-splash
        # logo opts in. No effect when fx is False.
        self._scanlines_on_complete = bool(scanlines_on_complete) and bool(fx)
        self._seed = seed
        self._rng = random.Random(seed)
        self._tick_idx = 0
        self._lock_ticks: List[int] = []
        self._plain: str = ""
        self._completed = False
        self._timer = None
        # Initial markup-stripped render so the widget doesn't flash
        # the raw target before the first tick fires.
        initial = (
            target_text
            if not fx
            else self._build_initial_cipher_frame(target_text)
        )
        super().__init__(initial, id=id, classes=classes)
        self.target_text = target_text

    # ------------------------------------------------------------------
    # Initial frame
    # ------------------------------------------------------------------
    def _build_initial_cipher_frame(self, target_text: str) -> str:
        """Render the all-cipher first frame so the widget doesn't flash
        the target before the timer fires.
        """
        plain = _RICH_MARKUP_RE.sub("", target_text)
        out: List[str] = []
        for ch in plain:
            if ch in ("\n", " "):
                out.append(ch)
            else:
                out.append(self._charset[self._rng.randrange(len(self._charset))])
        return "".join(out)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_mount(self) -> None:
        if not self._fx:
            # Jump straight to revealed and emit DecodeComplete.
            self.update(self.target_text)
            self._completed = True
            self.post_message(DecodeComplete())
            return

        # Build per-character lock-tick table from the current target.
        self._rebuild_lock_table()
        self._timer = self.set_interval(TICK_INTERVAL_S, self._tick)

    def on_unmount(self) -> None:
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
            self._timer = None

    # ------------------------------------------------------------------
    # Tick
    # ------------------------------------------------------------------
    def _rebuild_lock_table(self) -> None:
        self._plain = _RICH_MARKUP_RE.sub("", self.target_text)
        self._lock_ticks = []
        for ch in self._plain:
            if ch == "\n" or ch == " ":
                self._lock_ticks.append(0)
            else:
                self._lock_ticks.append(
                    self._rng.randint(1, self._ticks_per_char)
                )
        self._tick_idx = 0
        self._completed = False

    def _tick(self) -> None:
        if self._completed:
            return
        self._tick_idx += 1
        max_lock = max(self._lock_ticks) if self._lock_ticks else 0

        if self._tick_idx >= max_lock:
            # All characters revealed — final frame uses the original
            # target_text so any Rich markup snaps back into place.
            final = self.target_text
            if self._scanlines_on_complete:
                try:
                    from rich.text import Text
                    from .scanlines import apply_scanlines
                    final = apply_scanlines(Text.from_markup(final))
                except Exception:  # noqa: BLE001
                    final = self.target_text  # fail-soft: no scanlines
            self.update(final)
            self._completed = True
            if self._timer is not None:
                try:
                    self._timer.stop()
                except Exception:
                    pass
                self._timer = None
            self.post_message(DecodeComplete())
            return

        # Intermediate frame — render the plain cipher stream.
        frame_chars: List[str] = []
        for ch, lock in zip(self._plain, self._lock_ticks):
            if ch == "\n":
                frame_chars.append("\n")
            elif self._tick_idx >= lock:
                frame_chars.append(ch)
            else:
                frame_chars.append(
                    self._charset[self._rng.randrange(len(self._charset))]
                )
        self.update("".join(frame_chars))

    # ------------------------------------------------------------------
    # Public hooks (test + integration)
    # ------------------------------------------------------------------
    @property
    def completed(self) -> bool:
        """True once every character has locked into its final value."""
        return self._completed

    @property
    def ticks_per_char(self) -> int:
        return self._ticks_per_char

    @property
    def charset(self) -> str:
        return self._charset

    def set_target(self, target_text: str) -> None:
        """Swap the target string and restart the animation.

        Useful when the same widget instance is reused (e.g. dev tools
        / hot-reload). Tests use it to verify lock-table rebuild.
        """
        self.target_text = target_text
        if not self._fx:
            self.update(target_text)
            self._completed = True
            return
        self._rebuild_lock_table()
        self.update(self._build_initial_cipher_frame(target_text))


__all__ = [
    "DecodeChars",
    "DecodeComplete",
    "DEFAULT_CHARSET",
    "DEFAULT_TICKS_PER_CHAR",
    "TICK_INTERVAL_S",
    "decode_text",
]
