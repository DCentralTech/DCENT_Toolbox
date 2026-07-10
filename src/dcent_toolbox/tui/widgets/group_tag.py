# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""GroupTag — the DCENTRAL release-group sigil (flickering scene tag).

This is the scene-canon **group tag**: a small, slim, asymmetric
ASCII-art block that says only the release-group name and *flickers*
with an unstable, electrical-glitch cadence (80-120 ms). It is the
``Razor1911 laser-girl`` / ``FairLight logo`` / ``DEVIANCE broken-arc``
equivalent — the "we cracked & released this" sigil.

It is **deliberately separate** from
:class:`~dcent_toolbox.tui.widgets.particles_logo.ParticlesLogo`:

* ParticlesLogo is the **brand mark** (the company logo). Its pulse is
  a LOCKED gentle 4-frame 1.6 s breath (memory rule
  ). Never flicker it.
* GroupTag is the **release-group sigil**. The scene canon for a group
  tag is a *fast unstable flicker*, which would violate the
  ParticlesLogo gentle-vibe contract — so it lives here, in its own
  widget, on its own (fast, jittery) timer. The two never share code.

``--no-fx`` contract (same as BounceScroller / ParticlesLogo): when
``fx=False`` the flicker timer is **never started** — the widget
renders one stable frame and stays put. The timer is captured on
``on_mount`` and stopped on ``on_unmount`` (the
:mod:`dcent_toolbox.tui.fx.decode_chars` lifecycle idiom — no timer
leak).

Public API::

    from dcent_toolbox.tui.widgets.group_tag import (
        GROUP_TAG_TEXT,
        GroupTag,
    )

    yield GroupTag(fx=True)            # flickers
    yield GroupTag(fx=False)           # static, no timer
"""

from __future__ import annotations

import random
from typing import Optional

from textual.app import RenderResult
from textual.widgets import Static

# The sigil. Slim, asymmetric, bracketed — the canonical "[ GROUP R.G. ]"
# BBS/cracktro form. Kept short on purpose so it can sit in a title-bar
# corner without pushing layout around.
GROUP_TAG_TEXT: str = "▓▒░ [ DCENTRAL R.G. ] ░▒▓"

# Flicker frames. The "rest" frame is the stable sigil. The dim / glitch
# frames swap the shade-block ornament to read as an electrical flicker
# (NOT a strobe of the *text* — the DCENTRAL name itself never mutates,
# only the surrounding shade blocks, so it stays legible). The brackets
# and group name are byte-identical across every frame.
_FRAME_REST = "▓▒░ [ DCENTRAL R.G. ] ░▒▓"
_FRAME_DIM = "▒░  [ DCENTRAL R.G. ]  ░▒"
_FRAME_GLITCH = "░▒▓ [ DCENTRAL R.G. ] ▓▒░"
_FRAME_FLICK = " ▒░ [ DCENTRAL R.G. ] ░▒ "

_FRAMES: tuple[str, ...] = (
    _FRAME_REST,
    _FRAME_DIM,
    _FRAME_REST,
    _FRAME_GLITCH,
    _FRAME_REST,
    _FRAME_FLICK,
)

# Unstable flicker cadence: a fresh interval is drawn from this band on
# every tick so the cadence reads jittery / electrical, not metronomic.
_FLICK_MIN_S: float = 0.080
_FLICK_MAX_S: float = 0.120

# Neon-magenta — distinct from ParticlesLogo orange and from the green
# DECODE glow, so the group sigil reads as its own scene element.
_TAG_COLOR = "bold magenta"


class GroupTag(Static):
    """Flickering DCENTRAL release-group sigil.

    Parameters
    ----------
    fx
        When ``False`` (``--no-fx``): no flicker timer is started and the
        widget renders a single stable frame. Default ``True``.
    seed
        Optional RNG seed for the jitter so the flicker cadence is
        reproducible under tests.
    """

    DEFAULT_CSS = """
    GroupTag {
        width: auto;
        height: 1;
        background: transparent;
        content-align: center middle;
    }
    """

    can_focus = False

    def __init__(
        self,
        *,
        fx: bool = True,
        seed: int | None = None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self._fx = fx
        self._frame: int = 0
        self._rng = random.Random(seed)
        # Captured timer handle — stopped on unmount (decode_chars idiom).
        self._timer = None  # type: Optional[object]
        # Wave-9 perf: GroupTag is now in the B-toggle set (parity with
        # BounceScroller / RainbowBorderTimer / RasterBars). Start
        # unpaused under fx=True; --no-fx keeps the legacy "static, no
        # timer" contract.
        self._paused: bool = not fx

    # ------------------------------------------------------------------
    # B-toggle API (Wave-9 perf): pause/resume the flicker without
    # remounting. Mirrors BounceScroller / RainbowBorderTimer / RasterBars
    # so the main-screen B-toggle (T1 owns the wiring) can call into us
    # uniformly.
    # ------------------------------------------------------------------

    @property
    def paused(self) -> bool:
        """True when the flicker timer is parked."""
        return self._paused

    def pause(self) -> None:
        """Pause the flicker. Repaints once as the stable rest frame."""
        self._paused = True
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:  # noqa: BLE001
                pass
            self._timer = None
        # Settle on a stable frame so the parked sigil looks calm,
        # not frozen mid-glitch.
        self._frame = 0
        self._repaint()

    def resume(self) -> None:
        """Resume the flicker (no-op under fx=False — legacy contract)."""
        if not self._fx:
            self._paused = True
            return
        if not self._paused:
            return
        self._paused = False
        if self.is_mounted:
            self._schedule_next()

    def toggle_pause(self) -> bool:
        """Toggle the flicker and return the new paused state."""
        if self._paused:
            self.resume()
        else:
            self.pause()
        return self._paused

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        # Always paint one frame so the sigil is visible immediately.
        self._repaint()
        if not self._fx:
            # --no-fx: static sigil, NO flicker timer (no churn, no leak).
            return
        if self._paused:
            # Wave-9 perf: a pre-mount pause() (B-toggle wiring) parks
            # the flicker before the timer ever arms.
            return
        self._schedule_next()

    def on_unmount(self) -> None:
        # Mirror decode_chars.on_unmount — stop + drop the captured timer
        # so a dismissed/recreated screen never leaks a flicker callback.
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:  # noqa: BLE001
                pass
            self._timer = None

    # ------------------------------------------------------------------
    # Flicker
    # ------------------------------------------------------------------

    def _schedule_next(self) -> None:
        """(Re)arm a single-shot timer at a fresh jittered interval.

        Using ``set_timer`` (single-shot) re-armed each tick gives an
        unstable cadence — a fixed ``set_interval`` would read as a
        metronome, which is the wrong scene feel for a group tag.
        """
        delay = self._rng.uniform(_FLICK_MIN_S, _FLICK_MAX_S)
        self._timer = self.set_timer(delay, self._tick)

    def _tick(self) -> None:
        # Wave-9 perf: respect paused — a B-toggle pause may have landed
        # between the schedule and the dispatch.
        if self._paused:
            self._timer = None
            return
        self._frame = (self._frame + 1) % len(_FRAMES)
        self._repaint()
        # Re-arm only if still mounted (on_unmount drops the handle).
        if self.is_mounted and not self._paused:
            self._schedule_next()

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------

    def _current_text(self) -> str:
        if not self._fx:
            return _FRAME_REST
        return _FRAMES[self._frame]

    def _repaint(self) -> None:
        text = self._current_text()
        if not self._fx:
            # Plain — no colour markup under --no-fx.
            self.update(text)
            return
        self.update(f"[{_TAG_COLOR}]{text}[/{_TAG_COLOR}]")

    # ------------------------------------------------------------------
    # Test seams
    # ------------------------------------------------------------------

    def render(self) -> RenderResult:  # pragma: no cover - exercised via app
        # Static already handles render via update(); this keeps the
        # type-checker happy and documents that GroupTag is a Static.
        return super().render()

    def current_frame_text(self) -> str:
        """Plain (markup-free) text of the current frame (test helper)."""
        return self._current_text()

    @property
    def flicker_active(self) -> bool:
        """True when a flicker timer is armed (False under --no-fx or B-toggle pause)."""
        return self._timer is not None and not self._paused


__all__ = ["GROUP_TAG_TEXT", "GroupTag"]
