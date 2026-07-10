# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""AcceptFlash — THE DROP: a one-shot copper-flash on a pool-accepted share.

In a Bitcoin mining tool the *accepted share* is the music drop. This
widget is a 1-row, full-width bar that, **on each accepted-share event**,
runs a brief (~500 ms) cyan → magenta → white → magenta → cyan colour
ramp and then idles **invisible** until the next accepted share.

Hard contract (do not regress — see memory rule
):

* **Event-driven one-shot, NEVER an always-on effect.** No timer runs at
  mount or while idle. A timer exists *only* during an active flash; it
  is stopped and cleared the instant the ramp completes and on unmount.
  An always-on plasma/rotozoomer is the cosplay trap — the share IS the
  trigger.
* **Additive, never load-bearing.** Under ``--no-fx`` (``fx=False``) the
  widget still mounts (so the layout never shifts) but :meth:`flash` is
  a complete no-op — no timer, no animation. The accepted-share
  ``LogLine`` colouring + the ``▲`` non-color glyph (the a11y signal)
  happen in ``data.LogLine.render`` independently of this widget, so the
  drop is still perceptible with FX stripped.
* **No timer leaks.** Follows the ``decode_chars.DecodeChars`` lifecycle
  pattern: capture the ``set_interval`` handle, stop it in
  :meth:`on_unmount` and at end-of-ramp.

The widget is safe to instantiate without a running Textual app for unit
tests; only :meth:`on_mount` / :meth:`flash` touch the event loop, and
the pure ramp logic (:meth:`_advance`, :func:`flash_frame`) is exercised
directly by the test-suite.
"""

from __future__ import annotations

from typing import List, Optional, Tuple

from rich.text import Text
from textual.widgets import Static


# Timer cadence while a flash is running. ~14 fps — smooth enough for a
# half-second ramp without being expensive (it only runs *during* a
# flash, never at idle).
TICK_INTERVAL_S: float = 0.07

# The colour ramp, in order. Each entry is rendered for one tick. The
# total visible flash is ``len(_RAMP) * TICK_INTERVAL_S`` ≈ 0.49 s — the
# "~500 ms" in the contract. Palette matches the keygen theme
# (tui.tcss): cyan ``#1ff0ff`` → magenta ``#ff2bd6`` → white ``#e8fffb``.
# The ramp deliberately rises *and* falls so the bar swells then settles
# back to invisible (the State-of-the-Art beat-cut shape, not a strobe).
_RAMP: Tuple[str, ...] = (
    "#1ff0ff",  # cyan — leading edge
    "#9b6bff",  # cyan→magenta blend
    "#ff2bd6",  # magenta — the hit
    "#ff8be8",  # magenta→white blend
    "#e8fffb",  # white — peak
    "#ff8be8",  # decay
    "#ff2bd6",  # decay
    "#9b6bff",  # decay
)

# The bar glyph painted across the full width during a flash. A solid
# block reads as a copper bar; off-frames render nothing at all.
_BAR_GLYPH: str = "▀"


def flash_frame(step: int, width: int) -> Text:
    """Pure render of flash frame ``step`` at ``width`` columns.

    ``step`` outside ``[0, len(_RAMP))`` → an empty (invisible) frame.
    Used by :class:`AcceptFlash` and unit tests; no Textual required.
    """
    if width <= 0 or step < 0 or step >= len(_RAMP):
        return Text("")
    return Text(_BAR_GLYPH * width, style=f"bold {_RAMP[step]}")


class AcceptFlash(Static):
    """One-shot accepted-share copper-flash bar (1 row, full width).

    Mount one of these on any screen that wants the share to *land*.
    Call :meth:`flash` from the screen's accepted-share hook / log poll
    when a pool-accepted line appears. It is intentionally cheap and
    silent until then.

    Parameters
    ----------
    fx
        When ``False`` (``--no-fx`` / reduced-motion), :meth:`flash` is a
        no-op: no timer is scheduled and no frame is animated. The widget
        still mounts so the surrounding layout is identical with or
        without FX (the colour/glyph a11y signal lives in
        ``LogLine.render``, not here — FX additive, never load-bearing).
    """

    DEFAULT_CSS = """
    AcceptFlash {
        height: 1;
        width: 100%;
        content-align: center middle;
    }
    """

    can_focus = False

    def __init__(
        self,
        *,
        fx: bool = True,
        id: Optional[str] = None,  # noqa: A002
        classes: Optional[str] = None,
    ) -> None:
        # Idle render is empty → invisible 1-row bar.
        super().__init__("", id=id, classes=classes)
        self._fx = bool(fx)
        # ``None`` ⇒ idle / not flashing. An int in ``[0, len(_RAMP))``
        # is the current ramp step while a flash runs.
        self._step: Optional[int] = None
        self._timer = None  # textual Timer handle, captured for cleanup
        self._flash_count = 0  # diagnostics / test assertions

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    @property
    def is_flashing(self) -> bool:
        """True while a one-shot ramp is in progress."""
        return self._step is not None

    @property
    def flash_count(self) -> int:
        """Number of times :meth:`flash` actually started a ramp.

        Stays 0 forever under ``fx=False`` (no-op contract) — tests
        assert on this to prove the ``--no-fx`` strip.
        """
        return self._flash_count

    def flash(self) -> None:
        """Trigger one ~500 ms copper-flash ramp.

        * ``fx=False`` → complete no-op (no timer, no animation).
        * If a flash is already running, restart it from the top (a
          burst of accepted shares re-arms the hit rather than queueing
          — keeps it bounded + always one-shot).

        Safe to call when not mounted (no event loop): it simply sets
        the ramp state; :meth:`on_mount`-scheduled ticks (or a manual
        :meth:`_advance` in tests) drive the frames.
        """
        if not self._fx:
            return  # --no-fx: the drop's colour/glyph is in LogLine.render
        self._flash_count += 1
        self._step = 0
        self._paint()
        self._ensure_timer()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def on_unmount(self) -> None:
        # decode_chars pattern: never leak the interval.
        self._stop_timer()

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------
    def _ensure_timer(self) -> None:
        """Start the ramp timer if we're mounted and not already ticking.

        Guarded so calling :meth:`flash` before mount (tests) doesn't
        explode *and* doesn't leak an un-awaited ``Timer`` coroutine:
        ``Static.set_interval`` constructs the timer object *before* it
        raises ``RuntimeError`` when there's no running app, so we must
        check ``is_running`` (and that an app is attached) up front and
        never call ``set_interval`` off-app. Off-app, the ramp state is
        still set so ``_advance`` can be driven manually by tests.
        """
        if self._timer is not None:
            return
        # Only schedule when actually running inside a Textual app.
        if not getattr(self, "is_running", False):
            return
        try:
            _ = self.app  # raises NoActiveAppError off-app
        except Exception:  # noqa: BLE001
            return
        set_interval = getattr(self, "set_interval", None)
        if not callable(set_interval):
            return
        try:
            self._timer = set_interval(TICK_INTERVAL_S, self._advance)
        except Exception:  # noqa: BLE001 — defensive belt-and-braces
            self._timer = None

    def _stop_timer(self) -> None:
        timer = self._timer
        self._timer = None
        if timer is not None:
            try:
                timer.stop()
            except Exception:  # noqa: BLE001
                pass

    def _advance(self) -> None:
        """One ramp tick. Walks the ramp then stops + idles invisible.

        This is the timer callback *and* the test-driven stepper.
        """
        if self._step is None:
            # Defensive: a stray tick after completion — stop hard.
            self._stop_timer()
            return
        self._step += 1
        if self._step >= len(_RAMP):
            # Ramp complete — back to invisible, kill the timer. This is
            # what makes it a *one-shot*: zero idle cost afterwards.
            self._step = None
            self._stop_timer()
            self._render_invisible()
            return
        self._paint()

    def _paint(self) -> None:
        if self._step is None:
            self._render_invisible()
            return
        width = self._current_width()
        self._safe_update(flash_frame(self._step, width))

    def _render_invisible(self) -> None:
        self._safe_update(Text(""))

    def _current_width(self) -> int:
        """Best-effort widget width; falls back to a sane default.

        ``self.size`` is only meaningful once mounted; off-app (tests)
        we just use a default so :func:`flash_frame` still produces a
        non-empty bar to assert on.
        """
        try:
            w = int(self.size.width)
            if w > 0:
                return w
        except Exception:  # noqa: BLE001
            pass
        return 80

    def _safe_update(self, renderable: Text) -> None:
        try:
            self.update(renderable)
        except Exception:  # noqa: BLE001 — not mounted yet (tests)
            pass

    # ------------------------------------------------------------------
    # Test helpers (no Textual app required)
    # ------------------------------------------------------------------
    def _frames(self, width: int = 80) -> List[Text]:
        """Render the full ramp as a list of frames (pure, for tests)."""
        return [flash_frame(i, width) for i in range(len(_RAMP))]


__all__ = [
    "AcceptFlash",
    "flash_frame",
    "TICK_INTERVAL_S",
]
