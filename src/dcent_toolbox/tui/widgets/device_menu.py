# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-device / bulk-selection action menu.

Triggered by Enter on a DataTable row in MainScreen. The body is grouped
by risk into four sections: READ (green), WRITE (yellow),
DESTRUCTIVE (red), LAB (magenta). Tools listed are filtered down to:

* ``requires_target=True``, AND
* when ``len(targets) > 1``: ``supports_bulk=True`` only.
* when firmware-type known: ``tool_applies_to(spec, firmware)`` only
  (wave 5b — see :func:`dcent_toolbox.tui.tools.tool_applies_to`).
  For mixed-firmware bulk selection, a tool is eligible only if it
  applies to ALL selected miners' firmwares (or has an empty filter).

Returns ``(ToolSpec, args)`` on selection (args is always empty here —
the caller chains into :class:`ArgPromptModal` if the spec has args),
or ``None`` on Esc.

Ctrl+A toggles the firmware filter off — useful for advanced operators
who need to bypass the firmware check temporarily.
"""

from __future__ import annotations

from typing import Optional, Sequence

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static
from textual.widgets import OptionList
from textual.widgets.option_list import Option

from ..assets.scene import scene_empty_state, scene_header
from ..tools import ToolSpec, list_tools, tool_applies_to
from .palette import _format_option


# Order matters: READ first (most common), WRITE next, then DESTRUCTIVE,
# then LAB. The grouping doubles as a visual "safety ramp" — operators
# scan top to bottom and the colour gets hotter.
_RISK_ORDER = ("read", "write", "destructive", "lab")

# Common-tasks shortlist (TUI-5): the per-target verbs a home OR
# industrial operator reaches for most, surfaced ABOVE the full
# risk-ramped list so the menu isn't a wall of 50+ tools to scan. Each
# entry is a registry ToolSpec name; only those present + eligible (and
# firmware-compatible when the filter is on) are shown. Order = the
# inspect → tune → secure → recover journey.
_COMMON_TASK_NAMES: tuple[str, ...] = (
    "info",
    "diagnose",
    "fingerprint",
    "tune-profile",
    "fan-set",
    "audit",
    "harden",
    "reboot",
)
_RISK_LABEL = {
    "read": "READ",
    "write": "WRITE",
    "destructive": "DESTRUCTIVE",
    "lab": "LAB",
}


def _section_header(risk: str) -> Text:
    label = _RISK_LABEL[risk]
    token = {
        "read": "dcent-green",
        "write": "dcent-amber",
        "destructive": "dcent-red",
        "lab": "dcent-magenta",
    }[risk]
    return Text.from_markup(scene_header(label, token))


class DeviceActionMenu(ModalScreen[Optional[tuple[ToolSpec, dict]]]):
    """Action menu for a single device or a bulk selection."""

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Cancel", show=False),
        # Wave 5b: Ctrl+A toggles the firmware filter off (show all
        # tools regardless of target firmware) so advanced operators can
        # bypass the check temporarily.
        Binding("ctrl+a", "toggle_firmware_filter", "Filter all", show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .device-menu*.

    def __init__(
        self,
        targets: Sequence[str],
        *,
        specs: list[ToolSpec] | None = None,
        target_firmwares: Sequence[Optional[str]] | None = None,
    ) -> None:
        """Construct the menu.

        Args:
            targets: One or more target labels (IPs / IP·model strings).
            specs: Explicit ToolSpec list (test injection). Defaults to
                the full registry.
            target_firmwares: Parallel list of firmware-type strings —
                one per target. ``None`` entries mean "unknown firmware"
                (treated as wildcard by :func:`tool_applies_to`). If the
                whole arg is ``None``, no firmware filter is applied.
        """
        super().__init__(classes="device-menu")
        self._targets: list[str] = list(targets)
        self._all_specs: list[ToolSpec] = (
            list(specs) if specs is not None else list_tools()
        )
        # Coerce the firmware list to the same length as targets (pad
        # with None if shorter). None entries are wildcard.
        fw_in: list[Optional[str]] = (
            list(target_firmwares) if target_firmwares is not None else []
        )
        # Pad with None if mismatched.
        if fw_in and len(fw_in) < len(self._targets):
            fw_in = fw_in + [None] * (len(self._targets) - len(fw_in))
        self._target_firmwares: Optional[list[Optional[str]]] = (
            fw_in if target_firmwares is not None else None
        )
        self._option_list: OptionList | None = None
        self._option_to_spec: dict[str, ToolSpec] = {}
        # Wave 5b: filter starts ON; Ctrl+A flips it off.
        self._firmware_filter_on: bool = True
        # Count of tools hidden by the firmware filter on the last
        # render — surfaced in the footer hint.
        self._hidden_by_filter: int = 0
        self._footer_static: Static | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="device-menu-root", classes="device-menu-root"):
            yield Static(
                scene_header("ACTION", "dcent-amber")
                + " "
                + self._render_target_header(),
                classes="device-menu-title",
            )
            self._option_list = self._build_option_list()
            with VerticalScroll(classes="device-menu-body"):
                yield self._option_list
            self._footer_static = Static(
                self._render_footer_text(),
                classes="device-menu-footer",
            )
            yield self._footer_static

    def on_mount(self) -> None:
        if self._option_list is not None:
            self._option_list.focus()

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _render_target_header(self) -> str:
        n = len(self._targets)
        if n == 0:
            return "(no target)"
        if n == 1:
            return self._targets[0]
        return f"{n} miners selected"

    def _eligible_specs(self) -> list[ToolSpec]:
        """Return the specs that should be visible in the current menu.

        Updates :attr:`_hidden_by_filter` as a side effect so the footer
        can show "(N hidden — firmware filter)".
        """
        bulk = len(self._targets) > 1
        out: list[ToolSpec] = []
        hidden_by_firmware = 0
        for s in self._all_specs:
            if not s.requires_target:
                # Meta-entry exception: the DCENT_axe install wizard is the
                # install ACTION for a Bitaxe even though it carries
                # requires_target=False (it opens its own modal flow rather
                # than running through the tool dispatcher). Surface it for a
                # single Bitaxe-firmware target so a Bitaxe owner has a real
                # install action in the device menu instead of nothing. Every
                # other requires_target=False meta-entry stays palette-only.
                if (
                    s.name == "install-dcentaxe-wizard"
                    and not bulk
                    and self._target_firmwares
                    and (self._target_firmwares[0] or "").lower() == "bitaxe"
                ):
                    out.append(s)
                continue
            if bulk and not s.supports_bulk:
                continue
            # Wave 5b: firmware filter. Only applied when the caller
            # passed target_firmwares AND filter toggle is ON.
            if (
                self._firmware_filter_on
                and self._target_firmwares is not None
            ):
                # For bulk: spec must apply to EVERY target's firmware
                # (an empty applies_to_firmware passes for all by design,
                # and None firmwares are wildcard — see tool_applies_to).
                applies_all = all(
                    tool_applies_to(s, fw)
                    for fw in self._target_firmwares
                )
                if not applies_all:
                    hidden_by_firmware += 1
                    continue
            out.append(s)
        self._hidden_by_filter = hidden_by_firmware
        return out

    def _render_footer_text(self) -> str:
        """Footer text with optional firmware-filter hint."""
        parts = ["Enter pick", "Esc cancel", "Ctrl+A firmware filter"]
        if self._target_firmwares is not None:
            parts.append(self._firmware_filter_label())
        if self._firmware_filter_on and self._hidden_by_filter > 0:
            parts.append(f"{self._hidden_by_filter} hidden")
        if not self._firmware_filter_on:
            parts.append("filter OFF: showing all target tools")
        return " | ".join(p for p in parts if p)

    def _firmware_filter_label(self) -> str:
        """Short operator-facing firmware scope for the footer."""
        if not self._target_firmwares:
            return "firmware unknown"
        known = sorted({str(fw) for fw in self._target_firmwares if fw})
        unknown_count = sum(1 for fw in self._target_firmwares if not fw)
        if not known:
            return "firmware unknown"
        if unknown_count:
            known.append(f"{unknown_count} unknown")
        if len(known) == 1:
            return f"filter ON: {known[0]}"
        return "filter ON: mixed " + ", ".join(known)

    def _refresh_options(self) -> None:
        """Re-fill the option list in place (after filter toggle).

        We clear the existing OptionList and re-add its options rather
        than mounting a fresh widget — that avoids the
        ``DuplicateIds: device-menu-list`` race when ``remove()`` hasn't
        landed yet by the time ``mount()`` runs.
        """
        old = self._option_list
        if old is None:
            return
        self._option_to_spec.clear()
        new_options = self._compose_options()
        try:
            old.clear_options()
        except Exception:  # noqa: BLE001
            pass
        try:
            for opt in new_options:
                old.add_option(opt)
        except Exception:  # noqa: BLE001
            pass
        if self._footer_static is not None:
            try:
                self._footer_static.update(self._render_footer_text())
            except Exception:  # noqa: BLE001
                pass
        try:
            old.focus()
        except Exception:  # noqa: BLE001
            pass

    def _compose_options(self) -> list:
        """Return the list of Option objects for the current filter state.

        Layout: a COMMON TASKS shortlist first (TUI-5), then the full
        risk-ramped READ→WRITE→DESTRUCTIVE→LAB grouping. The COMMON rows
        are *duplicate references* to the same specs (operators can use
        either) — selecting either resolves the same ToolSpec.

        Pure helper so the refresh path can re-fill the existing
        OptionList without creating a new widget.
        """
        self._option_to_spec.clear()
        options: list = []
        specs = self._eligible_specs()
        eligible_names = {s.name for s in specs}

        # --- COMMON TASKS shortlist (top) -----------------------------
        common = [
            s
            for name in _COMMON_TASK_NAMES
            for s in specs
            if s.name == name and name in eligible_names
        ]
        if common:
            options.append(
                Option(
                    Text.from_markup(scene_header("COMMON TASKS", "dcent-cyan")),
                    id="__header__common",
                    disabled=True,
                )
            )
            for s in common:
                opt_id = f"common::{s.name}"
                self._option_to_spec[opt_id] = s
                options.append(Option(_format_option(s), id=opt_id))
            options.append(
                Option(Text(""), id="__gap__common", disabled=True)
            )

        # --- Full risk-ramped grouping --------------------------------
        by_risk: dict[str, list[ToolSpec]] = {}
        for s in specs:
            by_risk.setdefault(s.risk, []).append(s)
        first_section = True
        for risk in _RISK_ORDER:
            bucket = by_risk.get(risk, [])
            if not bucket:
                continue
            if not first_section:
                options.append(
                    Option(
                        Text(""),
                        id=f"__gap__{risk}",
                        disabled=True,
                    )
                )
            first_section = False
            options.append(
                Option(
                    _section_header(risk),
                    id=f"__header__{risk}",
                    disabled=True,
                )
            )
            for s in bucket:
                opt_id = f"tool::{s.name}"
                self._option_to_spec[opt_id] = s
                options.append(Option(_format_option(s), id=opt_id))
        if not options:
            if self._firmware_filter_on and self._hidden_by_filter > 0:
                empty_text = scene_empty_state(
                    "no firmware-compatible tools",
                    "Ctrl+A shows all target tools",
                )
            else:
                empty_text = scene_empty_state(
                    "no target tools",
                    "Pick a miner or use Ctrl+P for local commands",
                )
            options.append(
                Option(
                    Text.from_markup(empty_text),
                    id="__empty__",
                    disabled=True,
                )
            )
        return options

    def action_toggle_firmware_filter(self) -> None:
        """Ctrl+A: toggle the firmware filter on/off."""
        self._firmware_filter_on = not self._firmware_filter_on
        self._refresh_options()

    def _build_option_list(self) -> OptionList:
        # Single source of truth — share the composition helper so the
        # initial build and the Ctrl+A refresh never drift.
        return OptionList(
            *self._compose_options(),
            id="device-menu-list",
            classes="device-menu-list",
        )

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    @on(OptionList.OptionSelected, "#device-menu-list")
    def _on_option_selected(
        self, event: OptionList.OptionSelected
    ) -> None:
        opt_id = event.option.id
        if opt_id is None or opt_id.startswith("__"):
            return
        spec = self._option_to_spec.get(opt_id)
        if spec is None:
            return
        self.dismiss((spec, {}))

    # ------------------------------------------------------------------
    # Testing helpers
    # ------------------------------------------------------------------

    @property
    def eligible_specs(self) -> list[ToolSpec]:
        return self._eligible_specs()

    @property
    def targets(self) -> list[str]:
        return list(self._targets)


__all__ = ["DeviceActionMenu"]
