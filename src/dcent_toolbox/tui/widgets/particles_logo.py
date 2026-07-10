# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""D-Central "particles" logo — three-sphere brand mark for the TUI.

Three size variants (mini / medium / large), Rich-markup embedded,
``--no-fx`` aware (colour strips when ``fx=False``), with an optional
subtle 4-frame "pulse" breath animation (1.6 s cycle).

The pulse is intentionally SLOW and SUBTLE — same gentle-vibe rule as
:class:`~dcent_toolbox.tui.fx.bounce_scroll.BounceScroller` (amplitude 1,
wavelength 0.08). It is NOT a strobe, NOT a seizure effect. Don't make
it faster than 1.2 s per cycle. Don't add extra frames.

Public API::

    from dcent_toolbox.tui.widgets.particles_logo import (
        PARTICLES_LOGO_MINI,
        PARTICLES_LOGO_MEDIUM,
        PARTICLES_LOGO_LARGE,
        ParticlesLogo,
    )

    # Raw Rich-markup strings (for embedding in other Rich renderables):
    console.print(PARTICLES_LOGO_MINI)

    # Textual widget:
    yield ParticlesLogo(size="medium", fx=True, animated=True)
"""

from __future__ import annotations

import re
from typing import Literal

from rich.markup import render as _rich_render
from rich.text import Text
from textual.reactive import reactive
from textual.widgets import Static

Size = Literal["mini", "medium", "large"]


# ---------------------------------------------------------------------------
# Raw Rich-markup strings — these are the canonical brand-coloured renders.
# ---------------------------------------------------------------------------

PARTICLES_LOGO_MINI: str = (
    "              [orange1]▒██▒[/]\n"
    "       [orange1]▒█▒[/]    [orange1]█[/][white]░[/][orange1]██[/]\n"
    "   [orange1]▒▒[/]  [orange1]███[/]   [orange1]█████[/]\n"
    "  [orange1]▒██▒[/] [orange1]▓██▓[/][grey15]━━[/][orange1]█████[/]\n"
    "   [orange1]▒▒[/]  [orange1]▓██▓[/]   [orange1]▓██▓[/]\n"
    "       [orange1]▒█▒[/]     [orange1]▒▒[/]\n"
    "       [dim white]╶ D-CENTRAL ╴[/]\n"
)


PARTICLES_LOGO_MEDIUM: str = (
    "                                [orange1]▒▓██▓▒[/]\n"
    "                             [orange1]▒▓█[/][white]░░░░░[/][orange1]██▓▒[/]\n"
    "                            [orange1]▒█[/][white]░░ ░░░  ░[/][orange1]██▒[/]\n"
    "       [orange1]▒▓█▓▒[/]                [orange1]██[/][white]░░     ░░[/][orange1]███[/]\n"
    "     [orange1]▒██[/][white]░░░[/][orange1]██▒[/]              [orange1]████[/][white]░░  ░[/][orange1]▓████[/]\n"
    "    [orange1]▒█[/][white]░░    [/][orange1]█▒[/]              [orange1]█████████████[/]\n"
    "    [orange1]█[/][white]░░ ░░  [/][orange1]██[/][grey15]▰▰▰▰▰▰▰[/]       [orange1]▒████████████[/]\n"
    "    [orange1]█[/][white]░░    ░[/][orange1]██[/]       [grey15]▰▰▰▰▰[/][orange1]▓  ▓██████████▓[/]\n"
    "    [orange1]██[/][white]░░░░░[/][orange1]██▒[/]               [orange1]▒▓██████▓▒[/]\n"
    "    [orange1]▒██[/][white]░░░[/][orange1]██▒[/]                  [orange1]▒▓██▓▒[/]   [grey15]┃[/]\n"
    "     [orange1]▒█████▒[/]                          [grey15]┃[/]\n"
    "       [orange1]▒▒▒[/]                            [grey15]┃[/]\n"
    "                  [orange1]▒▓██▓▒[/]              [grey15]┃[/]\n"
    "               [orange1]▒▓█[/][white]░░░░░[/][orange1]██▓▒[/]         [grey15]┃[/]\n"
    "              [orange1]▒█[/][white]░░ ░░░  ░[/][orange1]██▒[/]        [grey15]┃[/]\n"
    "              [orange1]██[/][white]░░     ░░[/][orange1]███[/][grey15]▰▰▰▰▰▰▰┛[/]\n"
    "              [orange1]████[/][white]░░░░[/][orange1]▓█████[/]\n"
    "              [orange1]▒████████████▒[/]\n"
    "\n"
    "              [bold white]D ─ C E N T R A L[/]\n"
)


# Large = 80 cols × 36 rows. Big sphere top-right, small sphere upper-left,
# medium sphere bottom-center. Two thick bonds form an inverted V.
PARTICLES_LOGO_LARGE: str = (
    "                                              [orange1]▒▒▓▓▓▓▓▓▒▒[/]\n"
    "                                          [orange1]▒▓███[/][white]░░░░░░░░[/][orange1]███▓▒[/]\n"
    "                                       [orange1]▒▓█[/][white]░░░░          ░░░░[/][orange1]██▓▒[/]\n"
    "                                      [orange1]▒█[/][white]░░     ░░░░░░     ░░░░[/][orange1]██▒[/]\n"
    "                                     [orange1]▒█[/][white]░    ░░░    ░░░░    ░░░░[/][orange1]██▒[/]\n"
    "                                    [orange1]▒█[/][white]░░  ░░          ░░░    ░░[/][orange1]███▒[/]\n"
    "                                    [orange1]█[/][white]░░░░░             ░░░    ░░[/][orange1]███[/]\n"
    "                                    [orange1]█[/][white]░░░                ░░    ░[/][orange1]▓███[/]\n"
    "                                    [orange1]██[/][white]░░                ░    ░[/][orange1]▓████[/]\n"
    "                                    [orange1]███[/][white]░                    [/][orange1]▓██████[/]\n"
    "                                    [orange1]▒██[/][white]░░                ░[/][orange1]██████████[/]\n"
    "                                     [orange1]████[/][white]░░          ░░[/][orange1]▓████████████[/]\n"
    "        [orange1]▒▓██▓▓██▓▒[/]                     [orange1]▒█████[/][white]░░░░░░░░[/][orange1]▓███████████████▒[/]\n"
    "     [orange1]▒▓██[/][white]░░░░░░░░[/][orange1]██▓▒[/]                  [orange1]▒█████████████████████████████[/]\n"
    "   [orange1]▒▓█[/][white]░░░          ░[/][orange1]██▓▒[/]                  [orange1]▒██████████████████████████▒[/]\n"
    "  [orange1]▒█[/][white]░░  ░░░░          ░[/][orange1]█▓▒[/]                  [orange1]▒████████████████████▓▒[/]\n"
    " [orange1]▒█[/][white]░░░ ░░    ░░░         ░[/][orange1]█▒[/]                    [orange1]▒▓████████████▓▒[/]\n"
    " [orange1]██[/][white]░░░░         ░░         [/][orange1]██[/]                       [orange1]▒▒▓▓▓▓▒▒[/]\n"
    " [orange1]█[/][white]░░░             ░         [/][orange1]██[/][grey15]▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰▰[/]            [grey15]┃[/]\n"
    " [orange1]█[/][white]░░               ░        [/][orange1]██[/]                   [grey15]▰▰▰▰▰▰▰▰▰▰▰▰▰▰┛[/]\n"
    " [orange1]██[/][white]░                       ░[/][orange1]██[/]\n"
    " [orange1]▒██[/][white]░░                    ░[/][orange1]██▒[/]\n"
    "  [orange1]▒████[/][white]░░               ░[/][orange1]▓██▒[/]\n"
    "    [orange1]▒████[/][white]░░░         ░[/][orange1]▓████▒[/]\n"
    "      [orange1]▒▓███████████████▓▒[/]\n"
    "         [orange1]▒▓█████████▓▒[/]                              [grey15]┃[/]\n"
    "            [orange1]▒▓███▓▒[/]                                  [grey15]┃[/]\n"
    "                                                              [grey15]┃[/]\n"
    "                       [orange1]▒▒▓▓▓▓▓▓▒▒[/]                     [grey15]┃[/]\n"
    "                   [orange1]▒▓███[/][white]░░░░░░░░[/][orange1]███▓▒[/]                [grey15]┃[/]\n"
    "                [orange1]▒▓█[/][white]░░░░          ░░░░[/][orange1]██▓▒[/]            [grey15]┃[/]\n"
    "               [orange1]▒█[/][white]░░     ░░░░░░     ░░░░[/][orange1]██▒[/][grey15]▰▰▰▰▰▰▰▰▰▰▰┛[/]\n"
    "              [orange1]▒█[/][white]░    ░░░    ░░░░    ░░░░[/][orange1]██▒[/]\n"
    "             [orange1]▒█[/][white]░░  ░░          ░░░    ░░[/][orange1]███▒[/]\n"
    "             [orange1]█[/][white]░░░░░             ░░░    ░░[/][orange1]███[/]\n"
    "             [orange1]█[/][white]░░░                ░░    ░[/][orange1]▓███[/]\n"
    "             [orange1]██[/][white]░░                ░    ░[/][orange1]▓████[/]\n"
    "             [orange1]▒██[/][white]░░                ░[/][orange1]██████████[/]\n"
    "              [orange1]▒█████████████████████▒[/]\n"
    "                [orange1]▒▓██████████████▓▒[/]\n"
    "                     [orange1]▒▓████████▓▒[/]\n"
    "\n"
    "                  [bold white]░▒▓  D ─ C E N T R A L  ▓▒░[/]\n"
)


_VARIANTS: dict[Size, str] = {
    "mini": PARTICLES_LOGO_MINI,
    "medium": PARTICLES_LOGO_MEDIUM,
    "large": PARTICLES_LOGO_LARGE,
}


# ---------------------------------------------------------------------------
# Pulse animation — 4 frames, slow breath cycle (1.6 s @ 4 steps = 400 ms/frame).
# Each frame swaps the sphere body glyph (█/▓) to simulate a brightness pulse.
# Frame 0 and 2 are the "rest" state; 1 and 3 are the "swell" state. The cycle
# is 0 → 1 → 0 → 3 so the eye reads it as a breath (rest, in, rest, out).
# ---------------------------------------------------------------------------

_PULSE_FRAMES: int = 4
_PULSE_TICK_S: float = 0.40  # 4 frames × 0.4 s = 1.6 s breath cycle


def _apply_pulse(markup: str, frame: int) -> str:
    """Return *markup* with the pulse swap for *frame* applied.

    Operates on the raw markup string (NOT the rendered Text) so the
    Rich colour tags are preserved. The swap targets only the sphere
    body glyphs inside ``[orange1]…[/]`` runs — bonds (``grey15``),
    highlights (``white``), and the wordmark (``bold white``) are
    untouched.

    Frame 0 / 2 are the "rest" state (markup returned unchanged). Frame
    1 swells ``▓`` → ``█`` inside ``[orange1]`` runs; frame 3 dims
    ``▓`` → ``▒`` inside the same runs. The ``█`` / ``▒`` glyphs in
    rest frames pass through untouched — the cycle 0→1→0→3 reads as a
    breath in the eye.
    """
    if frame == 0 or frame == 2:
        return markup
    out: list[str] = []
    in_orange = False
    i = 0
    n = len(markup)
    open_tag = "[orange1]"
    close_tag = "[/]"
    while i < n:
        if not in_orange and markup.startswith(open_tag, i):
            in_orange = True
            out.append(open_tag)
            i += len(open_tag)
            continue
        if in_orange and markup.startswith(close_tag, i):
            in_orange = False
            out.append(close_tag)
            i += len(close_tag)
            continue
        ch = markup[i]
        if in_orange:
            if frame == 1 and ch == "▓":
                out.append("█")
            elif frame == 3 and ch == "▓":
                out.append("▒")
            else:
                out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


_MARKUP_TAG_RE = re.compile(r"\[/?[^\]]*\]")


def _strip_markup(markup: str) -> str:
    """Return *markup* with every ``[tag]``/``[/tag]`` removed.

    Used by the ``fx=False`` path so monochrome terminals (and
    ``--no-fx`` mode) still see the art without garbage tags. The
    regex matches both opening ``[orange1]`` / ``[bold white]`` style
    tags and the bare ``[/]`` close tag.
    """
    return _MARKUP_TAG_RE.sub("", markup)


# ---------------------------------------------------------------------------
# Textual widget
# ---------------------------------------------------------------------------


class ParticlesLogo(Static):
    """D-Central particles logo, rendered as a Textual ``Static``.

    Parameters
    ----------
    size
        ``"mini"``, ``"medium"``, or ``"large"``. Default ``"medium"``.
    fx
        When ``False`` (``--no-fx`` mode), Rich markup tags are stripped
        and the logo renders plain — no orange, no highlights, just the
        glyphs. Default ``True``.
    animated
        Enable the subtle 4-frame pulse breath. Only active when
        ``fx=True``. Default ``False``.
    """

    DEFAULT_CSS = """
    ParticlesLogo {
        width: auto;
        height: auto;
        background: transparent;
        content-align: center middle;
    }
    """

    can_focus = False

    # NOTE on naming: the audit spec calls this reactive ``size``, but
    # :class:`textual.widget.Widget` already defines ``size`` as a
    # built-in property returning the widget's terminal ``Size`` named
    # tuple — shadowing it breaks every Textual layout pass. Conservative
    # resolution per the task brief ("resolve TODO markers with the most
    # conservative choice"): expose the reactive as ``variant`` and keep
    # the public ``size=`` constructor kwarg the audit specified. The
    # ``variant`` reactive watcher does the size-change re-render.
    variant: reactive[Size] = reactive("medium")  # type: ignore[assignment]

    def __init__(
        self,
        *,
        size: Size = "medium",
        fx: bool = True,
        animated: bool = False,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(id=id, classes=classes)
        self.variant = size
        self._fx = fx
        # Animation honours --no-fx: when fx is False, animated is forced
        # off regardless of the constructor arg.
        self._animated = animated and fx
        self._frame: int = 0
        self._timer = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def on_mount(self) -> None:
        """Seed the first paint and start the pulse timer if animated."""
        self._repaint()
        if self._animated:
            # Capture the handle so on_unmount can stop it explicitly —
            # every other FX widget that owns a timer does. The L-keybind
            # detaches/re-attaches this widget, so an uncaptured timer
            # could leak on a stale reference. The 4-frame / 400 ms / 1.6 s
            # body-chars-only breath contract is LOCKED — only the timer
            # lifecycle is touched here, nothing visual.
            self._timer = self.set_interval(_PULSE_TICK_S, self._tick)

    def on_unmount(self) -> None:
        if self._timer is not None:
            try:
                self._timer.stop()
            except Exception:
                pass
            self._timer = None

    def _tick(self) -> None:
        self._frame = (self._frame + 1) % _PULSE_FRAMES
        self._repaint()

    # ------------------------------------------------------------------
    # Reactive — re-render whenever the variant ("size") changes
    # ------------------------------------------------------------------

    def watch_variant(self, _old: Size, _new: Size) -> None:
        # ``watch_variant`` may fire before mount; guard for that.
        if self.is_mounted:
            self._repaint()

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------

    def _repaint(self) -> None:
        markup = _VARIANTS[self.variant]
        if self._animated:
            markup = _apply_pulse(markup, self._frame)
        if not self._fx:
            markup = _strip_markup(markup)
            self.update(markup)
            return
        # Parse the markup once via Rich so Textual gets a styled Text
        # rather than re-parsing on every screen repaint.
        self.update(_rich_render(markup))

    # ------------------------------------------------------------------
    # Public helpers (test seams)
    # ------------------------------------------------------------------

    def render_to_text(self) -> Text:
        """Return the current frame as a Rich :class:`Text` (test helper)."""
        markup = _VARIANTS[self.variant]
        if self._animated:
            markup = _apply_pulse(markup, self._frame)
        if not self._fx:
            return Text(_strip_markup(markup))
        return _rich_render(markup)


__all__ = [
    "PARTICLES_LOGO_MINI",
    "PARTICLES_LOGO_MEDIUM",
    "PARTICLES_LOGO_LARGE",
    "ParticlesLogo",
]
