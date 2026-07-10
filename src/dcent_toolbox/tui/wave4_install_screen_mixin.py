# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 4 add-on screen mixin for the Install Wizard.

The integrator grafts ``InstallWizardScreenMixin`` onto
:class:`MainScreen` (or just copies the methods over) so the ``I``
keybinding has a handler to call. The mixin uses only public hooks
on MainScreen — :meth:`_resolved_targets`, ``self.app.push_screen``
— so it composes cleanly with the existing command-surface plumbing.

Usage in the integrator's merge::

    from dcent_toolbox.tui.wave4_install_screen_mixin import (
        InstallWizardScreenMixin,
    )

    class MainScreen(InstallWizardScreenMixin, Screen):
        ...

Or, equivalently, copy the two methods into MainScreen directly.
"""

from __future__ import annotations

from typing import Any, Optional

from .widgets.install_wizard import InstallWizard, WizardOutcome


class InstallWizardScreenMixin:
    """Adds ``action_install_wizard`` to a screen.

    Expects the host class to provide:

    * ``self._resolved_targets() -> list[str]`` — current cursor or
      bulk-select target list.
    * ``self.app`` (Textual App) with ``push_screen``.

    Both are present on :class:`tui.screens.main.MainScreen`.
    """

    def action_install_wizard(self) -> None:
        """``I`` keybinding handler — open the wizard.

        Pre-populates the wizard with the currently-focused device
        row (or the bulk-selected miners if bulk-select is active).
        """
        try:
            resolver = getattr(self, "_resolved_targets", None)
            targets = list(resolver()) if callable(resolver) else []
        except Exception:  # noqa: BLE001
            targets = []
        if not targets:
            # TUI-1: never a silent no-op. If the host screen offers the
            # pick-a-target hook, open it (Scan / Add-by-IP / Listen);
            # otherwise this stays the historical safe no-op.
            require = getattr(self, "_require_target", None)
            if callable(require):
                try:
                    require("Install DCENT_OS")
                except Exception:  # noqa: BLE001
                    pass
            return
        contexts = self._build_install_contexts(targets)
        wizard = InstallWizard(
            targets=targets,
            contexts=contexts,
        )
        try:
            self.app.push_screen(wizard, self._on_install_wizard_close)
        except Exception:  # noqa: BLE001
            return

    def _on_install_wizard_close(
        self, outcome: Optional[WizardOutcome]
    ) -> None:
        """Hook called when the wizard dismisses.

        Default implementation is a no-op — the wizard renders its
        own final state. The integrator can override to e.g. refresh
        the devices table after a successful install.
        """
        return

    def _build_install_contexts(
        self, targets: list[str]
    ) -> dict[str, dict[str, Any]]:
        """Best-effort extraction of (firmware, family, asic, ...) per IP.

        The default implementation looks at the data source's miners
        and pulls whatever fingerprint data it already has cached.
        Missing fields are left empty — the wizard treats them as
        "unknown" and downgrades route recommendations accordingly.
        """
        ds = getattr(self, "_data", None)
        if ds is None:
            return {}
        out: dict[str, dict[str, Any]] = {}
        try:
            devices = list(ds.devices())
        except Exception:  # noqa: BLE001
            return {}
        for ip in targets:
            ctx: dict[str, Any] = {}
            for m in devices:
                name = getattr(m, "name", "")
                if not isinstance(name, str):
                    continue
                if not (name == ip or name.startswith(ip + " ")):
                    continue
                ctx["firmware_type"] = _extract_firmware_type(m)
                family = _extract_family(m)
                if family:
                    ctx["family"] = family
                asic = _extract_field(m, ("asic", "chip", "asic_family"))
                if asic:
                    ctx["asic"] = asic
                sku = _extract_field(m, ("hashboard_sku", "hb_sku", "sku"))
                if sku:
                    ctx["hashboard_sku"] = sku
                board = _extract_field(
                    m, ("control_board", "ctrl_bd", "board")
                )
                if board:
                    ctx["control_board"] = board
                break
            out[ip] = ctx
        return out


def _extract_firmware_type(miner: Any) -> str:
    """Pull a firmware-type string from a Miner-like object."""
    fw = getattr(miner, "firmware", None)
    if fw is None:
        fw = getattr(miner, "firmware_type", None)
    if fw is None:
        return ""
    # Handle enums via .name and strings as-is.
    name = getattr(fw, "name", None)
    if isinstance(name, str):
        return name.lower()
    if isinstance(fw, str):
        return fw.lower()
    return ""


def _extract_family(miner: Any) -> str:
    """Best-effort family extraction from common miner attributes."""
    family = _extract_field(
        miner, ("family", "board_family", "platform")
    )
    if family:
        return family
    model = getattr(miner, "model", "") or getattr(miner, "name", "")
    if isinstance(model, str):
        model_l = model.lower()
        if "s9" in model_l:
            return "am1-s9"
        if "s17" in model_l:
            return "am2-s17"
        if "s19j pro" in model_l or "s19jpro" in model_l:
            return "am2-s19jpro"  # default to am2; Amlogic carrier flagged via control_board
        if "s19 pro" in model_l or "s19pro" in model_l:
            return "am2-s19pro"
        if "s21" in model_l:
            return "am3-aml-s21"
        if "s19k" in model_l:
            return "am3-aml-s19kpro"
    return ""


def _extract_field(obj: Any, names: tuple[str, ...]) -> str:
    for n in names:
        v = getattr(obj, n, None)
        if v:
            return str(v)
    return ""


__all__ = ["InstallWizardScreenMixin"]
