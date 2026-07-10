# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Reusable Textual widgets for the DCENT_OS Toolbox TUI.

The originally-stubbed widgets are now backed by the real implementations
under :mod:`dcent_toolbox.tui.fx`. We keep this module as a thin compat
shim so existing imports (``from ..widgets import BounceScroller``) keep
working — each name here is a tiny subclass of the matching ``fx``
widget that pins the ``fx-*`` CSS class the layout in ``tui.tcss``
hooks into.

The exported names:

- :class:`BounceScroller`      — demoscene sine-wave bouncing text scroller.
- :class:`ScanlineOverlay`     — invisible overlay; :func:`fx.apply_scanlines`
  handles text content.
- :class:`RainbowBorderTimer`  — invisible 1x1 widget that ticks the
  shared :class:`fx.RainbowHueTicker` for animating border colours.
- :class:`WaveText`            — per-character cyan→white shimmer.
"""

from __future__ import annotations

import colorsys

from rich.color import Color
from textual.widget import Widget
from textual.widgets import Static

from ..fx import BounceScroller as _FxBounceScroller
from ..fx import DecodeChars as _FxDecodeChars
from ..fx import DecodeComplete
from ..fx import RainbowHueTicker
from ..fx import WaveText as _FxWaveText
from ..fx.rainbow_border import DEFAULT_TICK_INTERVAL_S as _RAINBOW_TICK_S


class BounceScroller(_FxBounceScroller):
    """Sine-wave bouncing text scroller tagged with the ``fx-scroller`` CSS hook."""

    DEFAULT_CLASSES = "fx-scroller"


class DecodeChars(_FxDecodeChars):
    """Rolling-cipher reveal widget tagged with the ``fx-decode`` CSS hook."""

    DEFAULT_CLASSES = "fx-decode"


class WaveText(_FxWaveText):
    """Real shimmering wave text tagged with the ``fx-wave`` CSS hook."""

    DEFAULT_CLASSES = "fx-wave"

    @property
    def text(self) -> str:
        """The text the widget animates (used by tests + ``About`` view)."""
        return self._text


class ScanlineOverlay(Static):
    """No-op overlay kept for layout compatibility.

    For text content, callers use :func:`fx.apply_scanlines` directly.

    Still useful as an empty mounted widget so layouts that reserved
    space for an overlay don't shift when scanlines are toggled.
    """

    DEFAULT_CSS = ""
    DEFAULT_CLASSES = "fx-scanlines"

    def __init__(
        self,
        *,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__("", id=id, classes=classes)


class RainbowBorderTimer(Widget):
    """Invisible 1x1 widget that owns a shared :class:`RainbowHueTicker`.

    Mount one of these high in the tree; any widget that wants to render
    a rainbow border reads ``timer.ticker.value`` and feeds it into
    :func:`fx.render_rainbow`. The ticker is started on mount and
    stopped on unmount, so the timer goes away cleanly with the screen.
    """

    DEFAULT_CSS = """
    RainbowBorderTimer {
        display: none;
    }
    """
    DEFAULT_CLASSES = "fx-rainbow-border"

    can_focus = False

    # CSS rule on `.rainbow-border` is overridden inline on every tick
    # of the ticker — keep this constant in sync with fx.rainbow_border
    # (62% lightness, 100% saturation HSL).
    _BORDER_LIGHTNESS = 0.62
    _BORDER_SATURATION = 1.0

    def __init__(
        self,
        *,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
        frame_target: str | None = None,
        border_style: str = "heavy",
    ) -> None:
        super().__init__(id=id, classes=classes)
        self.ticker = RainbowHueTicker()
        self._frame_target = frame_target
        self._border_style = border_style
        # Parked by the `b` runtime FX toggle — when paused, the border
        # repaint tick is a no-op (the border keeps its last colour).
        self._paused = False

    @property
    def paused(self) -> bool:
        return self._paused

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    def toggle_pause(self) -> bool:
        self._paused = not self._paused
        return self._paused

    def on_mount(self) -> None:
        self.ticker.start(self)
        # Drive the border colour of the frame target on a parallel tick.
        # Matches fx.rainbow_border.DEFAULT_TICK_INTERVAL_S so the static
        # border colour cycles in lock-step with `render_rainbow` output
        # anywhere else in the UI. Each tick re-paints the bordered
        # container, so this is the single most expensive standing FX
        # cost — kept at ~10 Hz, not the CSS-keyframe 33 Hz.
        if self._frame_target is not None:
            self.set_interval(_RAINBOW_TICK_S, self._tick_frame_border)

    def on_unmount(self) -> None:
        self.ticker.stop()

    # ------------------------------------------------------------------
    # Internal: paint the border of `frame_target` with the current hue.
    # ------------------------------------------------------------------
    def _tick_frame_border(self) -> None:
        if self._paused:
            return
        try:
            target = self.app.query_one(f"#{self._frame_target}")
        except Exception:
            return
        hue = self.ticker.value
        r, g, b = colorsys.hls_to_rgb(
            hue % 1.0, self._BORDER_LIGHTNESS, self._BORDER_SATURATION
        )
        colour = Color.from_rgb(int(r * 255), int(g * 255), int(b * 255))
        try:
            target.styles.border = (self._border_style, colour.get_truecolor().hex)
        except Exception:
            # Textual may transiently fail to apply during teardown — ignore.
            return


# Command-surface modal screens + auxiliary widgets. Imported lazily
# inside MainScreen / DcentToolboxTUI; re-exported here so external
# callers and tests can grab them with a single `from ..widgets
# import ...` form.
from .arg_prompt import ArgPromptModal
from .bmu_wizard import BmuWizard
from .confirm import EVIDENCE_GAP_TARGETS, ProofLadderConfirm
from .device_menu import DeviceActionMenu
from .fleet_ops import (
    FLEET_OP_CATEGORIES,
    SCOPE_MODES,
    SCOPE_LABELS,
    FleetOpsMenu,
)
from .fleet_plan import FleetPlanTable
from .fleet_summary import (
    build_fleet_summary_table,
    render_fleet_summary_line,
    summarise_fleet,
)
# DCENTRAL release-group sigil. Export it here so screens can yield it.
from .group_tag import GROUP_TAG_TEXT, GroupTag
from .help import HelpModal
from .install_wizard import InstallWizard, WizardOutcome
from .nand_backup_wizard import (
    NandBackupWizard,
    WizardOutcome as NandBackupOutcome,
)
from .output_panel import OutputPanel
from .palette import CommandPalette
from .particles_logo import (
    PARTICLES_LOGO_LARGE,
    PARTICLES_LOGO_MEDIUM,
    PARTICLES_LOGO_MINI,
    ParticlesLogo,
)
from .reading import ReadingModal
# 8-subcommand SD-card wizard (Ctrl+D).
from .sdcard_wizard import SdCardWizard
# TUI usability pass (2026-06-02): empty-target picker +
# task-oriented landing launcher.
from .target_picker import PICKER_CHOICES, TargetPickerModal
from .launcher import LAUNCHER_GOALS, TaskLauncherModal


__all__ = [
    "BounceScroller",
    "DecodeChars",
    "DecodeComplete",
    "ScanlineOverlay",
    "RainbowBorderTimer",
    "WaveText",
    "CommandPalette",
    "DeviceActionMenu",
    "ArgPromptModal",
    "ProofLadderConfirm",
    "OutputPanel",
    "HelpModal",
    "EVIDENCE_GAP_TARGETS",
    # DCENTRAL release-group sigil
    "GroupTag",
    "GROUP_TAG_TEXT",
    "InstallWizard",
    "WizardOutcome",
    "BmuWizard",
    "NandBackupWizard",
    "NandBackupOutcome",
    # Fleet Ops Menu (F2)
    "FleetOpsMenu",
    "FleetPlanTable",
    "FLEET_OP_CATEGORIES",
    "SCOPE_MODES",
    "SCOPE_LABELS",
    "build_fleet_summary_table",
    "render_fleet_summary_line",
    "summarise_fleet",
    # D-Central particles logo
    "ParticlesLogo",
    "PARTICLES_LOGO_MINI",
    "PARTICLES_LOGO_MEDIUM",
    "PARTICLES_LOGO_LARGE",
    "ReadingModal",
    # SD-card wizard
    "SdCardWizard",
    # TUI usability pass (2026-06-02)
    "TargetPickerModal",
    "PICKER_CHOICES",
    "TaskLauncherModal",
    "LAUNCHER_GOALS",
]
