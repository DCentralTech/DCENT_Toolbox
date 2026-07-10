"""Structural + behavioral smoke test for the App class (``tui/app.py``).

This is the regression pin that catches the C1-class collapse the
2478-test suite missed. The parallel-worktree S2 both-keep merge left
``action_nand_backup_wizard`` with a *truncated body* — it fetches the
delegated screen action then returns ``None`` without ever calling it,
so **Ctrl+N is a silent no-op** — and made ``action_sdcard_wizard``'s
``except`` block log *both* wizard names.

Both methods do still exist as class functions even on the pre-fix
tree (the bug is behavioral, not a missing attribute), so a pure
``inspect.isfunction`` check is NOT sufficient on its own. The
load-bearing assertion here is therefore *behavioral*: each
``action_<name>`` delegating shim must actually invoke the
correspondingly-named action on ``self.screen``. That fails on the
pre-fix ``action_nand_backup_wizard`` and passes after the fix.

No real terminal / Textual harness is needed — the delegating shims
only touch ``self.screen``, so a lightweight stand-in ``self`` with a
sentinel screen exercises the exact dispatch path.
"""

from __future__ import annotations

import inspect

import pytest

from dcent_toolbox.tui.app import DcentToolboxTUI


def _binding_action_names() -> list[tuple[str, str]]:
    """Return ``(key, action)`` pairs for every ``Binding`` in ``BINDINGS``.

    Textual ``Binding`` objects carry the action name on ``.action``
    (e.g. ``"sdcard_wizard"``); the handler the framework dispatches
    to is ``action_<name>`` on the App.
    """
    pairs: list[tuple[str, str]] = []
    for binding in DcentToolboxTUI.BINDINGS:
        action = getattr(binding, "action", None)
        key = getattr(binding, "key", "<?>")
        if isinstance(action, str) and action:
            pairs.append((key, action))
    return pairs


class _SentinelScreen:
    """Stand-in screen that records which delegated action fired."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def action_nand_backup_wizard(self) -> None:
        self.calls.append("nand_backup_wizard")

    def action_sdcard_wizard(self) -> None:
        self.calls.append("sdcard_wizard")

    def action_bmu_wizard(self) -> None:
        self.calls.append("bmu_wizard")

    def action_install_wizard(self) -> None:
        self.calls.append("install_wizard")


class _FakeApp:
    """Minimal ``self`` for the delegating ``action_*`` shims.

    The shims only read ``self.screen`` and call the matching action
    on it, so this is enough to exercise the real dispatch path
    without standing up a Textual App / terminal.
    """

    def __init__(self) -> None:
        self.screen = _SentinelScreen()


def test_app_class_is_discoverable() -> None:
    """The App class exists and carries a non-empty BINDINGS list."""
    assert inspect.isclass(DcentToolboxTUI)
    assert isinstance(DcentToolboxTUI.BINDINGS, list)
    assert DcentToolboxTUI.BINDINGS, "BINDINGS must not be empty"


def test_app_instantiates_without_exception() -> None:
    """Constructing the App must not raise.

    Uses the deterministic mock seed so no network / live source is
    touched; ``__init__`` defers audio + screen mount to the Textual
    lifecycle, so this stays headless.
    """
    app = DcentToolboxTUI(seed=1)
    assert app is not None
    assert app._data_source is not None


def test_every_binding_action_resolves_to_a_class_function() -> None:
    """Every ``Binding`` action has an ``action_<name>`` class function.

    Structural floor: a missing/None attribute (the textbook
    nested-local collapse) would fail here even though the *specific*
    C1 instance happened to keep both attributes as functions.
    """
    missing: list[str] = []
    for key, action in _binding_action_names():
        method_name = f"action_{action}"
        attr = getattr(DcentToolboxTUI, method_name, None)
        if not inspect.isfunction(attr):
            missing.append(f"{key} -> {method_name} ({attr!r})")
    assert not missing, (
        "Binding actions with no class-level handler: "
        + "; ".join(missing)
    )


@pytest.mark.parametrize(
    ("method_name", "expected_call"),
    [
        ("action_nand_backup_wizard", "nand_backup_wizard"),
        ("action_sdcard_wizard", "sdcard_wizard"),
        ("action_bmu_wizard", "bmu_wizard"),
        ("action_install_wizard", "install_wizard"),
    ],
)
def test_delegating_shim_actually_invokes_screen_action(
    method_name: str, expected_call: str
) -> None:
    """C1 regression pin (behavioral).

    Each delegating ``action_<name>`` shim MUST call the
    same-named action on ``self.screen``. Pre-fix,
    ``action_nand_backup_wizard`` fetched the screen action then
    returned without calling it — Ctrl+N was a silent no-op. This
    test FAILS on that pre-fix body and PASSES after the de-truncation
    fix. ``action_sdcard_wizard`` / ``_bmu`` / ``_install`` are the
    correct-pattern peers the fix must mirror.
    """
    fake = _FakeApp()
    method = getattr(DcentToolboxTUI, method_name)
    # Call the unbound class function with our fake ``self`` so only
    # the ``self.screen`` delegation path is exercised.
    method(fake)
    assert fake.screen.calls == [expected_call], (
        f"{method_name} did not delegate to "
        f"screen.action_{expected_call} (calls={fake.screen.calls!r})"
    )


def test_every_wizard_binding_has_a_real_handler() -> None:
    """All ``*_wizard`` binding actions resolve to class functions.

    The wizard surface (Ctrl+N / Ctrl+D / Ctrl+B / I / persona
    Ctrl+R/H/F/E/Shift+B) is the keybinding set advertised in
    the project docs + the help modal that C1 silently broke. Guard against
    a future refactor stripping it entirely too.
    """
    wizard_actions = [
        (key, action)
        for key, action in _binding_action_names()
        if "wizard" in action
    ]
    assert len(wizard_actions) >= 5, (
        f"expected the full wizard binding surface, got "
        f"{wizard_actions!r}"
    )
    broken = [
        f"{key} -> action_{action}"
        for key, action in wizard_actions
        if not inspect.isfunction(
            getattr(DcentToolboxTUI, f"action_{action}", None)
        )
    ]
    assert not broken, (
        "Wizard bindings with no class-level handler: "
        + "; ".join(broken)
    )
