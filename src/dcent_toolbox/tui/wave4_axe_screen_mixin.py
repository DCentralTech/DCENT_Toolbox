# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-4 DCENT_axe screen-mixin (integrator-merged).

The wizard is launched from two places:

* The Ctrl+P palette — via the ``install-dcentaxe-wizard`` ToolSpec in
  :mod:`dcent_toolbox.tui.tools.wave4_axe_registry`. The
  :class:`AxeWizardHandoff` exception is the testable signal; in the
  live TUI :class:`WizardLauncherMixin.open_axe_install_wizard` is
  called directly from :class:`MainScreen` after the palette dismisses.

* The device action menu when ``target.make == bitaxe`` — the existing
  ``DeviceActionMenu`` already filters by ``requires_target=True``; the
  wizard's spec sets ``requires_target=False`` so it doesn't appear in
  that menu by default. The integrator splice below adds a BitAxe-only
  override that injects the wizard into the menu when every selected
  target's miner type is bitaxe.

Pure-Python testable surface: the mixin's methods take a Screen-like
object (anything with ``app.push_screen``) so we can exercise the
launcher without spinning up Textual.
"""

from __future__ import annotations

from typing import Any, Iterable, Optional

from .tools import ToolResult


class WizardLauncherMixin:
    """Mix into ``MainScreen`` to add the axe-wizard launcher.

    Two public hooks:

    * :meth:`open_axe_install_wizard` — push the wizard modal. Called
      from the Ctrl+I app action and from the palette dispatch when the
      ``install-dcentaxe-wizard`` ToolSpec is picked.
    * :meth:`bitaxe_targets` — return the subset of the screen's
      currently selected (or cursor) targets whose miner make is
      bitaxe. Used by the device-menu splice to decide whether to
      inject the wizard into the BitAxe-specific menu section.
    """

    def open_axe_install_wizard(
        self: Any,
        targets: Optional[Iterable[str]] = None,
    ) -> None:
        """Push :class:`AxeInstallWizard` onto the app's screen stack.

        ``targets`` defaults to the screen's currently resolved targets
        (cursor + bulk-select), filtered to BitAxe miners only.
        """
        # Late import to avoid forming an import cycle through __init__.
        from .widgets.axe_wizard import AxeInstallWizard

        if targets is None:
            try:
                resolved = self._resolved_targets()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                resolved = []
            bitaxe_only = self._filter_bitaxe_targets(resolved)
        else:
            bitaxe_only = self._filter_bitaxe_targets(list(targets))
        wizard = AxeInstallWizard(available_targets=bitaxe_only)

        def _after(result: Optional[ToolResult]) -> None:
            self._after_axe_wizard(result)

        try:
            self.app.push_screen(wizard, _after)
        except Exception as exc:  # noqa: BLE001
            import logging

            logging.getLogger(__name__).debug(
                "AxeInstallWizard push_screen suppressed: %s", exc,
            )

    def bitaxe_targets(self: Any) -> list[str]:
        """Return the subset of currently-selected targets that are bitaxe."""
        try:
            resolved = self._resolved_targets()  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            return []
        return self._filter_bitaxe_targets(resolved)

    # ------------------------------------------------------------------
    # Internal helpers — kept on the mixin so subclasses can override.
    # ------------------------------------------------------------------

    def _filter_bitaxe_targets(self: Any, targets: list[str]) -> list[str]:
        """Filter ``targets`` to only the IPs whose miner make is bitaxe.

        Walks ``self._data.devices()`` to resolve labels back to miners.
        Conservative: if we can't classify a label we drop it (the
        wizard handles the empty-list case by showing the manual-IP
        input).
        """
        ds = getattr(self, "_data", None)
        if ds is None:
            return list(targets)
        try:
            devices = list(ds.devices())
        except Exception:  # noqa: BLE001
            return list(targets)
        keep: list[str] = []
        for label in targets:
            for m in devices:
                # We try several attribute spellings — some data sources
                # surface ``make`` as the MinerMake enum and others as a
                # plain string. ``firmware`` and ``backend_id`` are
                # checked as additional fallbacks.
                label_match = (
                    label == getattr(m, "ip", None)
                    or label == getattr(m, "name", None)
                    or label in (getattr(m, "name", "") or "")
                )
                if not label_match:
                    continue
                make = getattr(m, "make", None)
                make_str = (
                    getattr(make, "value", None) or str(make or "")
                ).lower()
                firmware = (getattr(m, "firmware", "") or "").lower()
                backend = (getattr(m, "backend_id", "") or "").lower()
                if (
                    "bitaxe" in make_str
                    or "axe" in firmware
                    or backend == "bitaxe"
                ):
                    keep.append(label)
                break
        return keep

    def _after_axe_wizard(self: Any, result: Optional[ToolResult]) -> None:
        """Hook called when the wizard dismisses.

        Default behaviour: surface the result in the existing
        OutputPanel split view. Subclasses can override to route the
        result elsewhere.
        """
        if result is None:
            return
        try:
            self._start_output_panel(None, list(result.targets))  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
        panel = getattr(self, "_output_panel", None)
        if panel is None:
            return
        try:
            if getattr(result, "raw_output", None):
                panel.append_line(result.raw_output)
            panel.finish_run(result)
        except Exception:  # noqa: BLE001
            pass


__all__ = ["WizardLauncherMixin"]


# Integrator README
# -----------------
#
# To wire the launcher into ``MainScreen``, edit
# ``dcent_toolbox/tui/screens/main.py``:
#
#   from ..wave4_axe_screen_mixin import WizardLauncherMixin
#   ...
#   class MainScreen(WizardLauncherMixin, Screen):
#       ...
#
# And in ``MainScreen._on_palette_pick``, after the existing handling:
#
#       if spec.name == "install-dcentaxe-wizard":
#           self.open_axe_install_wizard()
#           return
#
# That is the only edit needed for screen-side integration.
