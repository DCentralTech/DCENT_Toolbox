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
        core = getattr(ds, "_miners", None)
        from dcent_toolbox.core.wizard_identity import identity_from_device_rows

        for ip in targets:
            ident = identity_from_device_rows([ip], devices, core)
            ctx: dict[str, Any] = {}
            if ident.get("model"):
                ctx["model"] = ident["model"]
            if ident.get("board_target"):
                ctx["board_target"] = ident["board_target"]
            if ident.get("family"):
                ctx["family"] = ident["family"]
            if ident.get("soc"):
                ctx["soc"] = ident["soc"]
            if ident.get("firmware") and not ctx.get("firmware_type"):
                ctx["firmware_type"] = ident["firmware"]
            if ident.get("ssh_port_open") is not None:
                ctx["ssh_port_open"] = ident["ssh_port_open"]
            if ident.get("ssh_authenticated") is not None:
                ctx["ssh_authenticated"] = ident["ssh_authenticated"]
            for m in devices:
                name = getattr(m, "name", "")
                if not isinstance(name, str):
                    continue
                if not (
                    name == ip
                    or name.startswith(ip + " ")
                    or name.startswith(ip + " ·")
                ):
                    continue
                fw = _extract_firmware_type(m)
                if fw:
                    ctx["firmware_type"] = fw
                board = _extract_field(
                    m, ("control_board", "ctrl_bd", "board")
                )
                if board:
                    ctx["control_board"] = board
                if not ctx.get("family") and board:
                    family = _extract_family(m, control_board=board)
                    if family:
                        ctx["family"] = family
                asic = _extract_field(m, ("asic", "chip", "asic_family"))
                if asic:
                    ctx["asic"] = asic
                sku = _extract_field(m, ("hashboard_sku", "hb_sku", "sku"))
                if sku:
                    ctx["hashboard_sku"] = sku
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


def _extract_family(miner: Any, *, control_board: str = "") -> str:
    """Best-effort family extraction from common miner attributes."""
    family = _extract_field(
        miner, ("family", "board_family", "platform")
    )
    if family:
        return family
    model = getattr(miner, "model", "") or getattr(miner, "name", "")
    if isinstance(model, str):
        model_l = model.lower()
        board = control_board or _extract_field(
            miner, ("control_board", "ctrl_bd", "board")
        )
        board_token = "".join(char for char in board.lower() if char.isalnum())
        is_amlogic = any(
            token in board_token
            for token in ("amlogic", "a113", "c76", "c81", "c83", "cbe")
        )
        is_cv1835 = any(token in board_token for token in ("cv1835", "cvitek", "c88", "cb8"))
        is_bb = any(token in board_token for token in ("am335", "beaglebone", "bb18"))
        compact = "".join(char for char in model_l if char.isalnum() or char == "+")

        if is_amlogic:
            exact_amlogic = (
                ("s19jpro+", "am3-aml-s19jproplus"),
                ("s19jproplus", "am3-aml-s19jproplus"),
                ("s19jxp", "am3-aml-s19jxp"),
                ("s19xp", "am3-aml-s19xp"),
                ("s19jpro", "am3-aml-s19jpro"),
                ("s19k", "am3-aml-s19kpro"),
                ("s21pro", "am3-aml-s21pro"),
                ("s21xp", "am3-aml-s21xp"),
                ("s21", "am3-aml-s21"),
                ("t21", "am3-aml-t21"),
            )
            for token, exact_family in exact_amlogic:
                if token in compact:
                    return exact_family
            return ""
        if is_cv1835:
            if "s19jpro" in compact:
                return "cv1835-s19jpro"
            if "s19k" in compact:
                return "cv1835-s19kpro"
            if "s19xp" in compact:
                return "cv1835-s19xp"
            if "t21" in compact:
                return "cv1835-t21"
            return ""
        if is_bb and "s19jpro" in compact:
            return "am3-bb-s19jpro"
        if "s9" in model_l:
            return "am1-s9"
        if "s17 pro" in model_l or "s17pro" in model_l:
            return "am2-s17p"
        if "s17" in model_l:
            return "am2-s17"
        if "s19j pro" in model_l or "s19jpro" in model_l:
            # XIL / BB / AML / CV — marketing name is not a control board.
            return ""
        if "s19 pro" in model_l or "s19pro" in model_l:
            return "am2-s19pro"
        # Modern S19/S21/T21 models span several controller families. Do not
        # infer Amlogic from the product label when the cached controller is absent.
    return ""


def _extract_field(obj: Any, names: tuple[str, ...]) -> str:
    for n in names:
        v = getattr(obj, n, None)
        if v:
            return str(v)
    return ""


__all__ = ["InstallWizardScreenMixin"]
