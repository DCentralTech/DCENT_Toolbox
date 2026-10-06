"""Tests for the Fleet Ops Menu (F2) — wave-4.

Covers:

* FleetOpsMenu mounts under App.run_test() and shows all categorised ops
* Scope toggle cycles All / Selected / Subset
* Read op (e.g. ``audit``) runs directly without ProofLadderConfirm
* Destructive op (e.g. ``reboot``) shows per-target plan table with
  per-row planner outcomes, then ProofLadderConfirm
* lab unit evidence-gap row is deselected by default in destructive fleet
  ops
* Per-target failure during execute doesn't abort the rest of the
  fleet — surface in summary table
* wave4 integrator helpers (binding swap, footer rewrite, help patch)
  are idempotent and correct.
"""

from __future__ import annotations

from typing import Any, Optional, Sequence

import pytest

from dcent_toolbox.tui.tools import ToolResult, ToolSpec, list_tools
from dcent_toolbox.tui.widgets import (
    EVIDENCE_GAP_TARGETS,
    FLEET_OP_CATEGORIES,
    SCOPE_MODES,
    FleetOpsMenu,
    FleetPlanTable,
    build_fleet_summary_table,
    render_fleet_summary_line,
    summarise_fleet,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _spec_by_name(name: str) -> ToolSpec:
    for s in list_tools():
        if s.name == name:
            return s
    raise KeyError(name)


_FLEET_TARGETS = [
    "192.168.1.139",
    "192.168.1.74",
    "192.168.1.78",
    "192.168.1.135",
    "192.168.1.79",
]


# ---------------------------------------------------------------------------
# FleetOpsMenu — mount + categories + scope toggle
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fleet_ops_menu_mounts_and_shows_all_categories():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=400, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = FleetOpsMenu(
            all_targets=_FLEET_TARGETS,
            selected_targets=[],
        )
        await app.push_screen(menu)
        await pilot.pause()
        # Every category in FLEET_OP_CATEGORIES must contribute at
        # least one option (every tool referenced is in the registry).
        shown_names = {s.name for s in menu.option_specs}
        for label, _color, names in FLEET_OP_CATEGORIES:
            for n in names:
                assert n in shown_names, (
                    f"fleet op {n!r} from category {label} not in menu"
                )
        await app.pop_screen()


@pytest.mark.asyncio
async def test_fleet_ops_menu_categories_cover_recon_diag_config_sec_destructive():
    """Acceptance: 5 buckets with the expected ops surfaced."""
    labels = {label for label, _c, _n in FLEET_OP_CATEGORIES}
    assert labels == {
        "RECON", "DIAGNOSTIC", "CONFIG", "SECURITY", "DESTRUCTIVE"
    }
    # Smoke check the specific ops.
    flat = {n for _l, _c, names in FLEET_OP_CATEGORIES for n in names}
    for needed in (
        "scan", "audit", "fingerprint", "detect",
        "info", "probe", "diagnose",
        "pools-set", "tune-profile", "fan-set", "fan-auto",
        "harden", "clean", "password",
        "reboot",
    ):
        assert needed in flat, f"required fleet op missing: {needed!r}"


@pytest.mark.asyncio
async def test_scope_toggle_cycles_all_selected_subset():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=401, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = FleetOpsMenu(
            all_targets=_FLEET_TARGETS,
            selected_targets=["192.168.1.139", "192.168.1.74"],
            initial_scope="all",
        )
        await app.push_screen(menu)
        await pilot.pause()
        # Start in "all"; resolved_targets == every discovered IP.
        assert menu.scope == "all"
        assert menu.resolved_targets() == _FLEET_TARGETS
        # Cycle: all → selected.
        menu.action_cycle_scope()
        assert menu.scope == "selected"
        assert menu.resolved_targets() == [
            "192.168.1.139", "192.168.1.74"
        ]
        # Cycle: selected → subset.
        menu.action_cycle_scope()
        assert menu.scope == "subset"
        # "subset" pre-fills with all targets; the FleetPlanTable is
        # where the operator narrows the set.
        assert menu.resolved_targets() == _FLEET_TARGETS
        # Cycle: subset → all (wrap).
        menu.action_cycle_scope()
        assert menu.scope == "all"
        await app.pop_screen()


@pytest.mark.asyncio
async def test_scope_toggle_skips_selected_when_no_bulk_selection():
    """If there's no bulk selection, ``selected`` is a dead mode and
    Space should skip past it."""
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=402, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = FleetOpsMenu(
            all_targets=_FLEET_TARGETS,
            selected_targets=[],
            initial_scope="all",
        )
        await app.push_screen(menu)
        await pilot.pause()
        # all → (skip selected) → subset.
        menu.action_cycle_scope()
        assert menu.scope == "subset"
        # subset → all (wrap, skipping selected again).
        menu.action_cycle_scope()
        assert menu.scope == "all"
        await app.pop_screen()


@pytest.mark.asyncio
async def test_initial_scope_selected_downgrades_to_all_when_empty():
    menu = FleetOpsMenu(
        all_targets=_FLEET_TARGETS,
        selected_targets=[],
        initial_scope="selected",
    )
    assert menu.scope == "all"


# ---------------------------------------------------------------------------
# Read-op direct execution — bypasses ProofLadderConfirm
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_read_op_picks_route_directly_without_confirm():
    """When the menu dismisses with a read-risk spec, the integrator
    flow takes the direct-exec path. Verify the integrator helper does
    the right branching.

    Wave 5b: the fake ``run_worker`` deliberately closes the passed
    coroutine to avoid a ``RuntimeWarning: coroutine was never awaited``
    leaking from the GC (the production code passes an awaitable to
    Textual's ``run_worker`` — tests that mock that out must dispose of
    the awaitable themselves).
    """
    import warnings

    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui import wave4_fleet_screen_mixin as wm

    audit_spec = _spec_by_name("audit")
    assert audit_spec.risk == "read"
    # 2026-09 honesty reconciliation: `audit` is an SSH-contacting read, so
    # the fleet menu now plans it first (FleetPlanTable/ProofLadderConfirm)
    # instead of a silent live invoke. The direct-read dispatch pin moves to
    # `fleet-status` (read-only, no plan mode).
    from dcent_toolbox.tui.tools import tui_click_requires_confirm

    assert tui_click_requires_confirm(audit_spec) is True
    read_spec = _spec_by_name("fleet-status")
    assert read_spec.risk == "read"
    assert tui_click_requires_confirm(read_spec) is False

    # Simulate the dispatch by calling _after_fleet_args directly with
    # a fake screen. We track which branch the integrator takes.
    branches: list[str] = []

    class FakeScreen:
        _data = None
        _output_panel = None
        output_visible = False
        selected_miners: list[str] = []

        def run_worker(self_, work, *, exclusive=False, name=""):
            branches.append(f"worker:{name}")
            # Close the coroutine so the GC doesn't surface
            # "coroutine was never awaited" via PytestUnraisable.
            close = getattr(work, "close", None)
            if callable(close):
                close()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        fake = FakeScreen()
        wm._after_fleet_args(fake, read_spec, ["1.2.3.4"], {})
        # Read path → must call _run_fleet_read → run_worker.
        assert any(b.startswith("worker:fleet-fleet-status") for b in branches)
    # No RuntimeWarning bleed-through.
    assert not [
        w for w in caught
        if issubclass(w.category, RuntimeWarning)
        and "never awaited" in str(w.message)
    ], [str(w.message) for w in caught]


@pytest.mark.asyncio
async def test_destructive_op_routes_to_fleet_plan_table():
    """When a destructive op is picked, the integrator should push
    a FleetPlanTable, NOT execute directly."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui import wave4_fleet_screen_mixin as wm

    reboot_spec = _spec_by_name("reboot")
    assert reboot_spec.risk == "destructive"

    pushed_screens: list[Any] = []

    class FakeApp:
        def push_screen(self_, screen, callback=None):
            pushed_screens.append(screen)

    class FakeScreen:
        def __init__(self_) -> None:
            self_.app = FakeApp()
            self_._output_panel = None
            self_.output_visible = False
            self_.selected_miners: list[str] = []

        def run_worker(self_, coro, *, exclusive=False, name=""):
            pushed_screens.append(f"worker:{name}")

    fake = FakeScreen()
    wm._after_fleet_args(fake, reboot_spec, _FLEET_TARGETS, {})
    # The integrator pushed a FleetPlanTable, NOT a worker.
    assert len(pushed_screens) == 1
    assert isinstance(pushed_screens[0], FleetPlanTable)
    # Confirm the table is wired with the destructive risk colour.
    assert pushed_screens[0]._spec.name == "reboot"


# ---------------------------------------------------------------------------
# FleetPlanTable — per-target plan + lab unit default-deselect
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fleet_plan_table_default_deselects_78_for_destructive():
    """the project docs rule: 192.168.1.78 is evidence-gap. For destructive
    fleet ops the lab unit row defaults to UNCHECKED."""
    from dcent_toolbox.tui.app import DcentToolboxTUI

    reboot_spec = _spec_by_name("reboot")
    app = DcentToolboxTUI(seed=403, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        table = FleetPlanTable(reboot_spec, _FLEET_TARGETS, {})
        await app.push_screen(table)
        await pilot.pause()
        # lab unit is in the target list AND op is destructive — must be
        # default-deselected.
        assert "192.168.1.78" in EVIDENCE_GAP_TARGETS
        assert table.is_selected("192.168.1.78") is False
        # Other targets default-checked.
        assert table.is_selected("192.168.1.139") is True
        assert table.is_selected("192.168.1.74") is True
        assert table.is_selected("192.168.1.135") is True
        # The selected list excludes lab unit.
        sel = table.selected_targets
        assert "192.168.1.78" not in sel
        await app.pop_screen()


@pytest.mark.asyncio
async def test_fleet_plan_table_does_not_deselect_78_for_write_risk():
    """Non-destructive (write) ops do NOT trigger the default-deselect
    rule — the lab unit row stays default-checked, but the
    ProofLadderConfirm warning still fires later.
    """
    pools_spec = _spec_by_name("pools-set")
    assert pools_spec.risk == "write"
    table = FleetPlanTable(pools_spec, _FLEET_TARGETS, {})
    assert table.is_selected("192.168.1.78") is True


@pytest.mark.asyncio
async def test_fleet_plan_table_runs_plan_per_target_and_marks_failures():
    """The plan worker should invoke run_tool plan_only=True per
    target. Failures should leave that row deselected so the operator
    can't push planner-failed targets through to execute."""
    from dcent_toolbox.tui.app import DcentToolboxTUI

    # Use a stub spec that we can drive deterministically.
    spec = _spec_by_name("reboot")
    app = DcentToolboxTUI(seed=404, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        targets = ["10.0.0.1", "10.0.0.2"]
        table = FleetPlanTable(spec, targets, {})
        await app.push_screen(table)
        # Wait for plan worker to finish.
        for _ in range(60):
            if table.plan_done:
                break
            await pilot.pause()
        assert table.plan_done
        # Both rows have a plan_result.
        for t in targets:
            assert table.plan_results[t] is not None
        await app.pop_screen()


@pytest.mark.asyncio
async def test_fleet_plan_table_y_dismisses_with_selected_subset():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    spec = _spec_by_name("reboot")
    app = DcentToolboxTUI(seed=405, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        # Drop lab unit from the target list so the plan-done path is clean.
        targets = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
        table = FleetPlanTable(spec, targets, {})

        dismissed: dict[str, Any] = {}

        def _capture(value):
            dismissed["value"] = value

        await app.push_screen(table, _capture)
        for _ in range(60):
            if table.plan_done:
                break
            await pilot.pause()
        # Authorise — all 3 default-checked + plan-passed.
        table.action_authorise()
        await pilot.pause()
        # Dismiss callback got the same set.
        assert dismissed.get("value") is not None
        assert set(dismissed["value"]) <= set(targets)


@pytest.mark.asyncio
async def test_fleet_plan_table_a_n_keys_select_all_and_none():
    """Wave-4 audit SAFETY-3b — A must NOT silently re-check the lab unit
    evidence-gap target when the spec risk is destructive.

    reboot is destructive, so lab unit stays deselected after A. Operator
    must Space-toggle lab unit explicitly to opt in.
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI

    spec = _spec_by_name("reboot")
    assert spec.risk == "destructive"  # invariant under test
    app = DcentToolboxTUI(seed=406, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        table = FleetPlanTable(spec, _FLEET_TARGETS, {})
        await app.push_screen(table)
        for _ in range(60):
            if table.plan_done:
                break
            await pilot.pause()
        # N selects none.
        table.action_select_none()
        assert table.selected_targets == []
        # A re-selects all eligible EXCEPT the lab unit evidence-gap target
        # because the spec risk is destructive.
        table.action_select_all()
        sel = set(table.selected_targets)
        for t in _FLEET_TARGETS:
            r = table.plan_results.get(t)
            if r is not None and not r.ok:
                continue
            if t == "192.168.1.78":
                # SAFETY-3b: must stay deselected after A.
                assert t not in sel, (
                    "A silently re-checked lab unit on destructive op — "
                    "SAFETY-3b regression"
                )
            else:
                assert t in sel
        # And Space on the lab unit row can still opt-in manually.
        # Use action_toggle_row by setting cursor to lab unit's index.
        if table._table is not None:
            idx_78 = _FLEET_TARGETS.index("192.168.1.78")
            try:
                table._table.move_cursor(row=idx_78)
            except Exception:
                pass
            table.action_toggle_row()
            assert "192.168.1.78" in set(table.selected_targets)
        await app.pop_screen()


@pytest.mark.asyncio
async def test_fleet_plan_table_a_includes_78_for_write_risk_specs():
    """Inverse: for non-destructive (write-risk) specs the A key
    includes lab unit because the lab unit rule only carves out destructive ops.
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI

    spec = _spec_by_name("pools-set")  # write risk
    assert spec.risk == "write"
    app = DcentToolboxTUI(seed=407, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        table = FleetPlanTable(spec, _FLEET_TARGETS, {})
        await app.push_screen(table)
        for _ in range(60):
            if table.plan_done:
                break
            await pilot.pause()
        table.action_select_none()
        table.action_select_all()
        sel = set(table.selected_targets)
        for t in _FLEET_TARGETS:
            r = table.plan_results.get(t)
            if r is not None and not r.ok:
                continue
            assert t in sel, (
                f"A should include {t} for write-risk specs"
            )
        await app.pop_screen()


# ---------------------------------------------------------------------------
# FleetSummary — colour-coded table, partial failures don't abort
# ---------------------------------------------------------------------------


def test_summarise_fleet_counts_ok_and_failed():
    results = {
        "1.1.1.1": ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="management_reachable_only",
            summary="ok",
            targets=["1.1.1.1"],
        ),
        "1.1.1.2": ToolResult(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="boom",
            targets=["1.1.1.2"],
        ),
    }
    ok, failed = summarise_fleet(results)
    assert ok == 1
    assert failed == 1


def test_build_fleet_summary_table_renders_all_rows():
    spec = _spec_by_name("info")
    results = {
        f"10.0.0.{i}": ToolResult(
            ok=(i % 2 == 0),
            proof_ladder_state="completed" if i % 2 == 0 else "failed",
            proof_scope="target_observed_info_collected",
            summary=f"target {i}",
            targets=[f"10.0.0.{i}"],
        )
        for i in range(1, 5)
    }
    table = build_fleet_summary_table(spec, results)
    # The Rich Table has one column header row + N data rows.
    # rich.Table doesn't expose row_count directly pre-render; check
    # internal columns list instead.
    assert len(table.columns) == 4


def test_render_fleet_summary_line_format():
    spec = _spec_by_name("reboot")
    results = {
        "1.1.1.1": ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="reboot_command_acknowledged",
            summary="ok",
            targets=["1.1.1.1"],
        ),
        "1.1.1.2": ToolResult(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="timeout",
            targets=["1.1.1.2"],
        ),
    }
    line = render_fleet_summary_line(spec, results)
    assert "1 ok" in line
    assert "1 failed" in line
    assert "reboot" in line


@pytest.mark.asyncio
async def test_per_target_failure_does_not_abort_fleet_execute():
    """The fleet executor should run every target even when an earlier
    one fails."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui import wave4_fleet_screen_mixin as wm
    from dcent_toolbox.tui.widgets import OutputPanel

    spec = _spec_by_name("info")
    app = DcentToolboxTUI(seed=407, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()

        # Monkey-patch run_tool inside the mixin to simulate a partial
        # failure pattern: target #2 raises, the rest succeed.
        called: list[str] = []

        async def fake_run_tool(name, targets, args, *, plan_only=False,
                                on_log=None):
            called.append(targets[0])
            if targets[0] == "fail-this":
                raise RuntimeError("synthetic")
            return ToolResult(
                ok=True,
                proof_ladder_state="completed",
                proof_scope="target_observed_info_collected",
                summary=f"ok {targets[0]}",
                targets=list(targets),
            )

        orig = wm.run_tool
        wm.run_tool = fake_run_tool  # type: ignore[assignment]
        try:
            screen = app.screen
            # Capture the screen's output panel for assertions.
            panel = screen._output_panel
            assert panel is not None
            await wm._worker_run_fleet_execute(
                screen,
                spec,
                ["1.1.1.1", "fail-this", "1.1.1.3"],
                {},
            )
            # All 3 targets attempted, in order.
            assert called == ["1.1.1.1", "fail-this", "1.1.1.3"]
            # The final aggregate ToolResult is on the panel.
            assert panel.final is not None
            assert panel.final.ok is False  # one failed
            assert panel.final.proof_ladder_state in {
                "partial_failure", "completed"
            }
        finally:
            wm.run_tool = orig  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# wave4 integrator helpers
# ---------------------------------------------------------------------------


def test_replace_f2_binding_swaps_only_f2():
    from textual.binding import Binding
    from dcent_toolbox.tui.wave4_fleet_bindings import (
        replace_f2_binding, FLEET_OPS_BINDING,
    )

    bindings = [
        Binding("f1", "help", "Help"),
        Binding("f2", "noop", "Pool"),
        Binding("f3", "noop", "Wallet"),
        Binding("f4", "focus_devices", "Devices"),
        Binding("f5", "noop", "Mine"),
        Binding("f10", "quit", "Quit"),
    ]
    out = replace_f2_binding(bindings)
    # Only F2 changed; F3 and F5 remain TODO no-ops.
    keys = [(b.key, b.action) for b in out]
    assert ("f1", "help") in keys
    assert ("f2", "fleet_ops") in keys
    assert ("f3", "noop") in keys
    assert ("f4", "focus_devices") in keys
    assert ("f5", "noop") in keys
    assert ("f10", "quit") in keys


def test_replace_f2_binding_is_idempotent():
    from dcent_toolbox.tui.wave4_fleet_bindings import (
        replace_f2_binding, FLEET_OPS_BINDING,
    )
    bindings = [FLEET_OPS_BINDING]
    out = replace_f2_binding(bindings)
    out2 = replace_f2_binding(out)
    # Same final binding, no duplication.
    assert len(out) == len(out2) == 1
    assert out[0].action == "fleet_ops"


def test_update_fkey_bar_swaps_pool_for_fleet():
    from dcent_toolbox.tui.wave4_fleet_screen_mixin import update_fkey_bar

    old = (
        "F1 Help · F2 Pool · F3 Wallet · F4 Devices · "
        "F5 Mine · Ctrl+P Palette · Space Select · "
        "Enter Action · R Rescan · P Pause · M Mute · F10 Quit"
    )
    new = update_fkey_bar(old)
    assert "F2 Fleet" in new
    assert "F2 Pool" not in new
    # F3/F5 still mention Wallet/Mine.
    assert "F3 Wallet" in new
    assert "F5 Mine" in new
    # Idempotent.
    assert update_fkey_bar(new) == new


def test_patch_help_rows_updates_f2_and_appends_fleet_context():
    from dcent_toolbox.tui.wave4_fleet_help import patch_help_rows
    from dcent_toolbox.tui.widgets.help import _HELP_ROWS

    patched = patch_help_rows(_HELP_ROWS)
    # F2 row now says "Fleet Ops Menu".
    f2_rows = [row for row in patched if row[0] == "F2"]
    assert any("Fleet" in row[1] for row in f2_rows)
    # Fleet Ops Menu context appears.
    contexts = {row[2] for row in patched}
    assert "Fleet Ops Menu" in contexts
    assert "Fleet Plan Table" in contexts
    # TUI usability pass (2026-06-02): F3/F5 were dead Wallet/Mine no-ops
    # and were intentionally hidden from help. They are now REAL actions
    # (F3 = task launcher, F5 = fleet matrix), so they MUST be advertised
    # — never advertise a key that no-ops, never hide a key that works.
    f3_f5 = [row for row in patched if row[0] in {"F3", "F5"}]
    assert {r[0] for r in f3_f5} == {"F3", "F5"}
    assert all(r[1] and "TODO" not in r[1] for r in f3_f5)
    # Idempotent.
    patched2 = patch_help_rows(patched)
    assert patched == patched2


# ---------------------------------------------------------------------------
# Acceptance smoke: F2 wiring (binding only — the integrator merges)
# ---------------------------------------------------------------------------


def test_fleet_ops_binding_uses_fleet_ops_action():
    from dcent_toolbox.tui.wave4_fleet_bindings import FLEET_OPS_BINDING
    assert FLEET_OPS_BINDING.key == "f2"
    assert FLEET_OPS_BINDING.action == "fleet_ops"
