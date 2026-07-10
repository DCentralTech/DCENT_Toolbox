"""Single-source regression pin for the `lab unit` evidence-gap sentinel.

the project docs flags 192.168.1.78 as a non-root stock-Amlogic
evidence-gap install target: it must NOT be flashed/OTA'd without
explicit operator authorisation. The canonical owner of that sentinel
is :data:`dcent_toolbox.core.evidence_gap.EVIDENCE_GAP_TARGETS`, a
TUI-independent core module that ``confirm.py`` re-exports (as
``EVIDENCE_GAP_TARGETS``) and the two primary CLI destructive paths
import (as ``EVIDENCE_GAP_IPS``).

The two CLI literals — ``cli/commands/install.py::EVIDENCE_GAP_IPS`` and
``cli/commands/factory_reset.py::EVIDENCE_GAP_IPS`` — are the actual
commands a customer runs to flash / factory-reset a unit, so they are the
highest-stakes copies. They previously held their own hand-copied
``frozenset({"192.168.1.78"})`` literal (citing "the TUI is optional, so
we can't import it"); they now source the constant from the core module and
are pinned here alongside the TUI surfaces.

Demoscene Review v2 finding **V2-X7** (latent-safety): the constant
was copy-pasted as an independent ``frozenset({...})`` literal in
``sdcard_wizard.py``, ``axe_wizard.py`` and
``install/wizard_steps/plan.py`` instead of being imported from the
canonical owner the way ``ssh_enabler_wizard`` /
``nand_backup_wizard`` already do. All copies were value-identical
*today*, so this was maintainer-drift risk, not an active bypass — but
``axe_wizard``'s copy gates a real miner-IP OTA push, so a future
stale copy would silently re-open `lab unit`.

This test makes the drift impossible to ship: every wizard surface
that gates on the sentinel must expose the **same frozenset object**
(``is`` identity, not merely ``==``) as ``confirm``'s. A future edit
that re-introduces a local literal — even a value-identical one —
fails CI here because a fresh ``frozenset(...)`` is a distinct object.

Scope note: this is purely a constant-source pin. It does NOT exercise
the double-Y / typed-ack gate behaviour itself (that lives in
``test_sdcard_command`` / ``test_axe_wizard`` / ``test_install_wizard``
/ ``test_command_surface``). The gate logic is unchanged by the
single-source consolidation — only where the constant comes from
changed, never its value or the gates that consume it.
"""

from __future__ import annotations

from dcent_toolbox.cli.commands import factory_reset as factory_reset_cmd
from dcent_toolbox.cli.commands import install as install_cmd
from dcent_toolbox.core import evidence_gap as core_evidence_gap
from dcent_toolbox.tui.install.wizard_steps import plan as plan_step
from dcent_toolbox.tui.widgets import axe_wizard
from dcent_toolbox.tui.widgets import confirm
from dcent_toolbox.tui.widgets import nand_backup_wizard
from dcent_toolbox.tui.widgets import sdcard_wizard
from dcent_toolbox.tui.widgets import ssh_enabler_wizard

# The canonical owner lives in a TUI-independent core module; confirm.py
# re-exports it. Every other surface must point AT this object.
_CANONICAL = core_evidence_gap.EVIDENCE_GAP_TARGETS

# All modules that gate on the lab unit evidence-gap sentinel. Every one of
# these used to (or, for the two correct ones, already does) expose
# ``EVIDENCE_GAP_TARGETS`` — they must all resolve to the SAME object.
_GATING_MODULES = {
    "confirm": confirm,
    "sdcard_wizard": sdcard_wizard,
    "axe_wizard": axe_wizard,
    "plan_step": plan_step,
    "ssh_enabler_wizard": ssh_enabler_wizard,
    "nand_backup_wizard": nand_backup_wizard,
}

# The two PRIMARY CLI destructive paths a customer actually runs. They
# expose the sentinel under the name ``EVIDENCE_GAP_IPS`` (vs the TUI's
# ``EVIDENCE_GAP_TARGETS``) but must resolve to the SAME core object.
_CLI_GATING_MODULES = {
    "cli.commands.install": install_cmd,
    "cli.commands.factory_reset": factory_reset_cmd,
}


def test_canonical_sentinel_shape() -> None:
    """The core EVIDENCE_GAP_TARGETS is a frozenset containing lab unit."""
    assert isinstance(_CANONICAL, frozenset)
    assert "192.168.1.78" in _CANONICAL
    # The sentinel set is intentionally tiny — guard against accidental
    # widening (which would over-gate) or emptying (which would silently
    # disable the lab unit protection entirely).
    assert _CANONICAL == frozenset({"192.168.1.78"})


def test_confirm_reexports_the_core_canonical() -> None:
    """confirm.py is now a re-export, not an independent literal."""
    assert confirm.EVIDENCE_GAP_TARGETS is _CANONICAL


def test_cli_paths_share_the_core_canonical_object() -> None:
    """install.py / factory_reset.py EVIDENCE_GAP_IPS is the SAME object.

    These are the highest-stakes copies — the literal command a customer
    runs to flash or factory-reset a unit. A future maintainer who
    re-introduces a local ``frozenset({"192.168.1.78"})`` literal in
    either CLI path (even a value-identical one), or who widens the set in
    one copy but not the others, creates a *distinct* object and trips this
    ``is``-identity assertion before it can ship.
    """
    for name, module in _CLI_GATING_MODULES.items():
        sentinel = getattr(module, "EVIDENCE_GAP_IPS", None)
        assert sentinel is not None, (
            f"{name} no longer exposes EVIDENCE_GAP_IPS — the lab unit "
            "single-source contract requires the CLI destructive paths to "
            "import it from dcent_toolbox.core.evidence_gap"
        )
        assert sentinel is _CANONICAL, (
            f"{name}.EVIDENCE_GAP_IPS is a DIFFERENT object from the core "
            "EVIDENCE_GAP_TARGETS — a local literal has been re-introduced "
            "or the set was widened in one CLI copy. Import it from "
            "`dcent_toolbox.core.evidence_gap` instead."
        )


def test_cli_paths_contain_dot78() -> None:
    """Defensive value check on the CLI sentinels (independent of identity)."""
    for name, module in _CLI_GATING_MODULES.items():
        sentinel = getattr(module, "EVIDENCE_GAP_IPS")
        assert "192.168.1.78" in sentinel, (
            f"{name}.EVIDENCE_GAP_IPS no longer contains 192.168.1.78 — "
            "the evidence-gap gate would be disabled on a primary CLI path"
        )


def test_all_gating_modules_share_one_object() -> None:
    """Every wizard surface uses the SAME frozenset object as confirm.

    ``is`` identity — not just ``==``. A future maintainer who
    re-introduces a local ``frozenset({"192.168.1.78"})`` literal
    (even a value-identical one) creates a *distinct* object and trips
    this assertion, so drift cannot ship. ``axe_wizard``'s copy gates a
    real miner-IP OTA push; this pin is the thing that keeps a stale
    copy from silently re-opening `lab unit`.
    """
    for name, module in _GATING_MODULES.items():
        sentinel = getattr(module, "EVIDENCE_GAP_TARGETS", None)
        assert sentinel is not None, (
            f"{name} no longer exposes EVIDENCE_GAP_TARGETS — the lab unit "
            "single-source contract requires every gating surface to "
            "import (and re-export) it from confirm"
        )
        assert sentinel is _CANONICAL, (
            f"{name}.EVIDENCE_GAP_TARGETS is a DIFFERENT object from "
            "confirm.EVIDENCE_GAP_TARGETS — a local literal has been "
            "re-introduced (V2-X7 drift). Import it from "
            "`.confirm` / `...widgets.confirm` instead."
        )


def test_all_gating_modules_contain_dot78() -> None:
    """Defensive value check, independent of the identity assertion.

    Even if some future refactor legitimately changes how the object
    is shared, the lab unit protection must never be absent from any gating
    surface.
    """
    for name, module in _GATING_MODULES.items():
        sentinel = getattr(module, "EVIDENCE_GAP_TARGETS")
        assert "192.168.1.78" in sentinel, (
            f"{name}.EVIDENCE_GAP_TARGETS no longer contains "
            "192.168.1.78 — the evidence-gap gate would be disabled"
        )


def test_plan_step_helper_still_consumes_the_shared_set() -> None:
    """The PlanStep evidence-gap helper still works post-consolidation.

    ``plan.has_evidence_gap_target`` is the load-bearing consumer that
    arms the install-wizard DOUBLE-Y gate; the consolidation only
    changed where ``EVIDENCE_GAP_TARGETS`` is sourced, not the helper.
    """
    assert plan_step.has_evidence_gap_target(["192.168.1.78"]) is True
    assert plan_step.has_evidence_gap_target(["192.168.1.99"]) is False
    assert plan_step.has_evidence_gap_target([]) is False
    assert plan_step.has_evidence_gap_target(None) is False  # type: ignore[arg-type]
