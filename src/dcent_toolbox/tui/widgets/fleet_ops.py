# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FleetOpsMenu — F2 fleet-wide multi-target operations modal.

This modal is the entry point for fleet operations: a single curated
list of common verbs you'd want to run against every (or many)
discovered miners at once. The DEVICES table + DeviceActionMenu remains
the per-row entry point; this menu is the "operate on the fleet" entry
point.

Categories (and their colour bucket):

* RECON       — green   — scan / audit / fingerprint / detect
* DIAGNOSTIC  — green/yellow — info / probe / diagnose
* CONFIG      — yellow  — pools-set / tune-profile / fan-set / fan-auto
* SECURITY    — yellow/red — harden / clean / password
* DESTRUCTIVE — red     — reboot

Selection flow:

1. Operator scopes the run — "all discovered" / "selected" / "subset".
   Toggled with Space; right-arrow flips through scope modes too.
2. Picks an op with Enter. If the op has args, ``ArgPromptModal``
   collects them.
3. For ``read``-risk ops the menu dismisses with a result payload that
   tells the caller to run directly. For ``write``/``destructive``
   ops the caller routes through the per-target plan view + Y-confirm
   (see :mod:`screens.main` integration).

Dismiss value is ``(ToolSpec, args, list[targets])`` on selection, or
``None`` on Esc.
"""

from __future__ import annotations

from typing import Iterable, Optional, Sequence

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from ..tools import ToolSpec, list_tools


# The curated fleet-op list. Each entry is (tool_name, category_label,
# colour). Order inside each category matters — common verbs first.
# Names MUST match the registered ToolSpec names.
FLEET_OP_CATEGORIES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("RECON",       "green",   ("scan", "audit", "fingerprint", "detect")),
    ("DIAGNOSTIC",  "cyan",    ("info", "probe", "diagnose")),
    ("CONFIG",      "yellow",  ("pools-set", "tune-profile", "fan-set", "fan-auto")),
    ("SECURITY",    "magenta", ("harden", "clean", "password")),
    ("DESTRUCTIVE", "red",     ("reboot",)),
)


# Scope selector modes — cycle in this order on Space / right-arrow.
SCOPE_MODES: tuple[str, ...] = ("all", "selected", "subset")
SCOPE_LABELS: dict[str, str] = {
    "all":      "All discovered miners",
    "selected": "Bulk-selected miners",
    "subset":   "Pick a subset (post-plan)",
}


def _section_header(label: str, color: str) -> Text:
    return Text.from_markup(f"[bold {color}]── {label} ──[/bold {color}]")


def _format_op(spec: ToolSpec) -> Text:
    """Render one fleet-op row."""
    risk_color = {
        "read": "green",
        "write": "yellow",
        "destructive": "red",
        "lab": "magenta",
    }.get(spec.risk, "white")
    badge = f"[bold {risk_color}][{spec.risk.upper():^11}][/bold {risk_color}]"
    body = f" {spec.title} — {spec.description}"
    return Text.from_markup(badge + body)


# Navigation entries — the two read-only fleet dashboards (killer
# feature #5). These are NOT registry ToolSpecs; selecting one dismisses
# with the matching ``FLEET_NAV_*`` sentinel string instead of the usual
# ``(ToolSpec, args, targets)`` tuple, and MainScreen routes it to the
# pushable screen. TUI-2: this makes the fleet map/matrix reachable from
# inside the TUI (the F2 menu), not just via ``dcent fleet map``.
FLEET_NAV_MAP = "fleet-map"
FLEET_NAV_MATRIX = "fleet-matrix"
_NAV_ENTRIES: tuple[tuple[str, str, str], ...] = (
    (FLEET_NAV_MAP, "Open the live fleet MAP",
     "Sparklines + live nonce stream + chain-yield bars (read-only)."),
    (FLEET_NAV_MATRIX, "Open the fleet MATRIX",
     "Dense status grid of every miner (read-only)."),
)


class FleetOpsMenu(ModalScreen[Optional[object]]):
    """Fleet-wide operation picker with scope selector.

    Constructed with:

    * ``all_targets`` — every discovered miner IP (from data source)
    * ``selected_targets`` — current bulk-select set (may be empty)
    * ``specs`` — override (testing only); defaults to ``list_tools()``

    Dismisses with ``(ToolSpec, args_dict, targets)`` when the operator
    picks an op, with a ``FLEET_NAV_*`` sentinel string when the operator
    picks a fleet-dashboard navigation entry, or ``None`` on Esc.
    """

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Close",   show=False),
        Binding("space",  "cycle_scope",   "Scope",   show=False),
        Binding("right",  "cycle_scope",   "Scope",   show=False),
        Binding("f1",     "open_help",     "Help",    show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .fleet-ops*.

    def __init__(
        self,
        all_targets: Sequence[str],
        *,
        selected_targets: Sequence[str] = (),
        specs: list[ToolSpec] | None = None,
        initial_scope: str = "all",
    ) -> None:
        super().__init__(classes="fleet-ops")
        self._all_targets: list[str] = list(all_targets)
        self._selected_targets: list[str] = list(selected_targets)
        self._all_specs: list[ToolSpec] = (
            list(specs) if specs is not None else list_tools()
        )
        # Spec lookup by name.
        self._spec_by_name: dict[str, ToolSpec] = {
            s.name: s for s in self._all_specs
        }
        if initial_scope not in SCOPE_MODES:
            initial_scope = "all"
        # If operator opened the menu with nothing selected, "selected"
        # is a dead mode — start at "all".
        if initial_scope == "selected" and not self._selected_targets:
            initial_scope = "all"
        self._scope: str = initial_scope
        # Widgets filled in compose.
        self._title_label: Static | None = None
        self._scope_label: Static | None = None
        self._option_list: OptionList | None = None
        self._option_to_spec: dict[str, ToolSpec] = {}

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="fleet-ops-root", classes="fleet-ops-root"):
            self._title_label = Static(
                "─ FLEET OPERATIONS ─",
                classes="fleet-ops-title",
            )
            yield self._title_label
            self._scope_label = Static(
                self._render_scope_line(),
                classes="fleet-ops-scope",
            )
            yield self._scope_label
            self._option_list = self._build_option_list()
            with VerticalScroll(classes="fleet-ops-body"):
                yield self._option_list
            yield Static(
                "Enter Select · Space Scope · Esc Close · F1 Help",
                classes="fleet-ops-footer",
            )

    def on_mount(self) -> None:
        if self._option_list is not None:
            try:
                self._option_list.focus()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # Render helpers
    # ------------------------------------------------------------------

    def _resolved_target_count(self) -> int:
        return len(self.resolved_targets())

    def _render_scope_line(self) -> str:
        scope = self._scope
        n = self._resolved_target_count()
        label = SCOPE_LABELS.get(scope, scope)
        if scope == "selected" and not self._selected_targets:
            return (
                f"Scope: [bold yellow]{label}[/bold yellow]   "
                f"[dim](no bulk selection — Space to cycle)[/dim]"
            )
        return (
            f"Scope: [bold cyan]{label}[/bold cyan]   "
            f"[bold]{n}[/bold] target{'s' if n != 1 else ''}   "
            f"[dim](Space to cycle: "
            + " · ".join(
                f"[bold]{m}[/bold]" if m == scope else m
                for m in SCOPE_MODES
            )
            + ")[/dim]"
        )

    def _build_option_list(self) -> OptionList:
        """Build the categorized op list, one section per category."""
        options: list = []
        self._option_to_spec.clear()

        # --- VIEW section (navigation) — fleet map + matrix dashboards.
        # Leads the menu so the killer-feature dashboards are the first
        # thing the operator sees (TUI-2). These dismiss with a sentinel,
        # not a ToolSpec.
        options.append(
            Option(
                _section_header("VIEW", "cyan"),
                id="__header__VIEW",
                disabled=True,
            )
        )
        for nav_id, title, desc in _NAV_ENTRIES:
            options.append(
                Option(
                    Text.from_markup(
                        f"[bold cyan][{'VIEW':^11}][/bold cyan] "
                        f"{title} — {desc}"
                    ),
                    id=f"nav::{nav_id}",
                )
            )

        first_section = False
        for label, color, names in FLEET_OP_CATEGORIES:
            bucket: list[ToolSpec] = []
            for name in names:
                spec = self._spec_by_name.get(name)
                if spec is None:
                    continue
                bucket.append(spec)
            if not bucket:
                continue

            if not first_section:
                options.append(
                    Option(
                        Text(""),
                        id=f"__gap__{label}",
                        disabled=True,
                    )
                )
            first_section = False

            options.append(
                Option(
                    _section_header(label, color),
                    id=f"__header__{label}",
                    disabled=True,
                )
            )
            for spec in bucket:
                opt_id = f"op::{spec.name}"
                self._option_to_spec[opt_id] = spec
                options.append(Option(_format_op(spec), id=opt_id))

        if not options:
            options.append(
                Option(
                    Text.from_markup(
                        "[italic dim]No fleet ops registered[/]"
                    ),
                    id="__empty__",
                    disabled=True,
                )
            )

        return OptionList(
            *options,
            id="fleet-ops-list",
            classes="fleet-ops-list",
        )

    def _refresh_scope_label(self) -> None:
        if self._scope_label is not None:
            self._scope_label.update(self._render_scope_line())

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def action_cycle_scope(self) -> None:
        """Space / right-arrow: cycle scope mode."""
        try:
            idx = SCOPE_MODES.index(self._scope)
        except ValueError:
            idx = 0
        # Cycle, skipping "selected" if the operator has no selection
        # (keeps the UX honest — no scope claims zero targets except
        # when "selected" is the intentional landing).
        n = len(SCOPE_MODES)
        for step in range(1, n + 1):
            candidate = SCOPE_MODES[(idx + step) % n]
            if candidate == "selected" and not self._selected_targets:
                continue
            self._scope = candidate
            break
        self._refresh_scope_label()

    def action_open_help(self) -> None:
        """F1: open the help modal stacked on top.

        We don't dismiss this menu — the operator can come back to it.
        """
        try:
            from .help import HelpModal
            self.app.push_screen(HelpModal())
        except Exception:  # noqa: BLE001
            return

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    @on(OptionList.OptionSelected, "#fleet-ops-list")
    def _on_option_selected(
        self, event: OptionList.OptionSelected
    ) -> None:
        opt_id = event.option.id
        if opt_id is None or opt_id.startswith("__"):
            return
        # Navigation entry (fleet map / matrix) — dismiss with the bare
        # sentinel string; MainScreen routes it to the pushable screen.
        if opt_id.startswith("nav::"):
            self.dismiss(opt_id[len("nav::"):])
            return
        spec = self._option_to_spec.get(opt_id)
        if spec is None:
            return
        targets = self.resolved_targets()
        self.dismiss((spec, {}, targets))

    # ------------------------------------------------------------------
    # Public read-only API used by callers + tests
    # ------------------------------------------------------------------

    def resolved_targets(self) -> list[str]:
        """Resolve the current scope to a concrete target list.

        Scope semantics:

        * ``all``      — every discovered miner
        * ``selected`` — current bulk-selected miners
        * ``subset``   — currently same as ``all``; the per-target plan
          table in the next phase is where the operator deselects
          rows. Returning ``all`` here makes that next step the single
          source of truth for the subset.
        """
        if self._scope == "selected":
            return list(self._selected_targets)
        # "all" and "subset" both pre-load the full list. "subset" is a
        # signal to the caller that the operator wants to refine inside
        # the per-target plan table.
        return list(self._all_targets)

    @property
    def scope(self) -> str:
        return self._scope

    @property
    def scope_label(self) -> str:
        return SCOPE_LABELS.get(self._scope, self._scope)

    @property
    def all_targets(self) -> list[str]:
        return list(self._all_targets)

    @property
    def selected_targets(self) -> list[str]:
        return list(self._selected_targets)

    @property
    def option_specs(self) -> list[ToolSpec]:
        """Tools currently shown as options (excludes section headers)."""
        return list(self._option_to_spec.values())


__all__ = [
    "FleetOpsMenu",
    "FLEET_OP_CATEGORIES",
    "SCOPE_MODES",
    "SCOPE_LABELS",
    "FLEET_NAV_MAP",
    "FLEET_NAV_MATRIX",
]
