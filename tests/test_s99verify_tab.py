"""Tests for the S99verify V1-V14 detail tab (supremacy/s2-06).

Covers:

* PROVEN-state envelope renders verdict + all 14 V-check rows.
* PARTIAL-state envelope (some V<N> failing late) classifies correctly.
* FAILED-state envelope (a critical V<=10 check failing) classifies as
  FAILED.
* UNVERIFIABLE-state envelope (no checks) renders the magenta verdict.
* Empty state — no s99verify.json on the target prints the operator
  guidance and the empty-row table.
* Refresh is plan-only (no silent SSH). ``_do_live_fetch`` is the
  authorized live path.
* Bounded SSH retry (2 attempts, 2 s timeout each) is honored.
* Schema-v2 fields are tolerated in both shapes (task-spec
  ``{status, evidence}`` and on-miner Phase 4A ``{passed, detail}``).
* The tab mounts as the 8th tab on the detail screen.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional

import pytest


# ---------------------------------------------------------------------------
# Fixture data
# ---------------------------------------------------------------------------


def _v_names() -> list[tuple[str, str]]:
    """Canonical (V<N>, name) pairs matching the on-miner script."""
    return [
        ("V1", "ssh-reachable"),
        ("V2", "mcp-reachable"),
        ("V3", "dashboard-served"),
        ("V4", "dcentrald-running"),
        ("V5", "psu-engaged"),
        ("V6", "pic-fw-validated"),
        ("V7", "chain-yield-acceptable"),
        ("V8", "stratum-handshake"),
        ("V9", "first-nonce"),
        ("V10", "first-share"),
        ("V11", "fan-cap-honored"),
        ("V12", "thermal-supervisor-ok"),
        ("V13", "no-no-nonce-stall"),
        ("V14", "upgrade-stage-cleared"),
    ]


def _proven_envelope_task_schema() -> dict[str, Any]:
    """Task-spec schema-v2 shape: checks=[{id, name, status, evidence}]."""
    checks = [
        {
            "id": cid,
            "name": name,
            "status": "PASS",
            "evidence": f"{name} ok",
        }
        for cid, name in _v_names()
    ]
    return {
        "version": 2,
        "board_family": "am2",
        "board_target": "am2-s19jpro-zynq",
        "platform": "am2",
        "verdict": "PROVEN",
        "checks": checks,
        "timing": {
            "chain_enum_s": 12.4,
            "first_nonce_s": 31.0,
            "first_share_s": 62.7,
        },
        "last_mining_proof_at": "2026-05-15T19:42:11Z",
        "all_passed": True,
    }


def _proven_envelope_onmin_schema() -> dict[str, Any]:
    """On-miner Phase 4A shape: checks=[{id, passed, detail}]."""
    checks = [
        {"id": cid, "passed": True, "detail": f"{name} ok"}
        for cid, name in _v_names()
    ]
    return {
        "version": 2,
        "board_family": "am3-bb",
        "platform": "am3-bb",
        "all_passed": True,
        "checks": checks,
        "timing": {
            "chain_enum_s": 18.0,
            "first_nonce_s": 90.0,
            "first_share_s": 126.0,
        },
        "completed_at": "2026-05-13T22:13:08Z",
    }


def _partial_envelope() -> dict[str, Any]:
    """V1..V10 pass, V11..V14 fail — classifies as PARTIAL."""
    checks = []
    for cid, name in _v_names():
        idx = int(cid[1:])
        passed = idx <= 10
        checks.append(
            {"id": cid, "passed": passed, "detail": f"{name}: ok" if passed else f"{name}: late-check failed"}
        )
    return {
        "version": 2,
        "board_family": "am3-aml",
        "platform": "am3-aml",
        "checks": checks,
        "all_passed": False,
        "timing": {
            "chain_enum_s": 40.0,
            "first_nonce_s": 80.0,
            "first_share_s": 140.0,
        },
    }


def _failed_envelope() -> dict[str, Any]:
    """V9 (first-nonce) FAILS — critical check, classifies as FAILED."""
    checks = []
    for cid, name in _v_names():
        idx = int(cid[1:])
        passed = idx != 9
        checks.append(
            {"id": cid, "passed": passed, "detail": f"{name}: late timeout" if not passed else f"{name}: ok"}
        )
    return {
        "version": 2,
        "board_family": "cv1835",
        "checks": checks,
        "all_passed": False,
        "timing": {
            "chain_enum_s": 35.0,
            "first_nonce_s": 240.0,  # > 120 budget, will render red
            "first_share_s": None,
        },
    }


def _unverifiable_envelope() -> dict[str, Any]:
    return {
        "version": 2,
        "board_family": "am1-s9",
        "checks": [],
    }


# ---------------------------------------------------------------------------
# Injectable SSH fetcher helpers
# ---------------------------------------------------------------------------


class FakeSshFetcher:
    """Async callable that records call counts and returns staged text."""

    def __init__(
        self,
        text: Optional[str] = None,
        *,
        raise_on_call: bool = False,
        fail_first_n: int = 0,
        timeout_after_n: int = 0,
    ) -> None:
        self.text = text
        self.raise_on_call = raise_on_call
        self.fail_first_n = fail_first_n
        self.timeout_after_n = timeout_after_n
        self.calls: list[tuple[str, float, int]] = []

    async def __call__(self, path: str, timeout: float, retries: int) -> Optional[str]:
        self.calls.append((path, timeout, retries))
        if self.raise_on_call:
            raise RuntimeError("ssh transport refused")
        if self.fail_first_n > 0:
            self.fail_first_n -= 1
            return None
        if self.timeout_after_n > 0:
            self.timeout_after_n -= 1
            await asyncio.sleep(timeout + 1.0)
            return None
        return self.text


# ---------------------------------------------------------------------------
# 1. Pure parse helpers
# ---------------------------------------------------------------------------


def test_parse_checks_handles_task_spec_schema():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import parse_checks

    env = _proven_envelope_task_schema()
    checks = parse_checks(env)
    assert len(checks) == 14
    assert [c.cid for c in checks] == [cid for cid, _ in _v_names()]
    assert all(c.status == "PASS" for c in checks)
    assert checks[0].name == "ssh-reachable"
    assert "ok" in checks[0].evidence


def test_parse_checks_handles_onmin_schema():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import parse_checks

    env = _proven_envelope_onmin_schema()
    checks = parse_checks(env)
    assert len(checks) == 14
    assert all(c.status == "PASS" for c in checks)
    # Names should be auto-synthesized from canonical V<N> mapping.
    assert checks[0].name == "ssh-reachable"
    assert checks[7].name == "stratum-handshake"


def test_parse_checks_ignores_non_dict_items_and_missing_id():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import parse_checks

    env = {
        "checks": [
            {"id": "V1", "passed": True, "detail": "ok"},
            None,
            42,
            {"passed": False},  # missing id
            {"id": "V14", "passed": False, "detail": "no env"},
        ]
    }
    checks = parse_checks(env)
    assert [c.cid for c in checks] == ["V1", "V14"]


def test_classify_verdict_explicit_field_wins():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    env = {"verdict": "PARTIAL", "checks": []}
    assert classify_verdict(env) == "partial"


def test_classify_verdict_does_not_let_explicit_proven_hide_failures():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    env = _failed_envelope()
    env["verdict"] = "PROVEN"
    assert classify_verdict(env) == "failed"


def test_classify_verdict_does_not_let_explicit_proven_hide_missing_checks():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    assert classify_verdict({"verdict": "PROVEN", "checks": []}) == "unverifiable"


def test_classify_verdict_proven_from_all_passed():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    assert classify_verdict(_proven_envelope_onmin_schema()) == "proven"


def test_classify_verdict_partial_when_only_late_checks_fail():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    env = _partial_envelope()
    # all_passed=False explicitly; PARTIAL because zero late + zero critical
    # ... but n_fail > 0 — synthesis chooses 'partial' because only V11..V14
    # fail and ``all_passed`` is False (so the all_passed branch routes to
    # partial when n_fail==0; we have n_fail>0 here so the synthesizer
    # checks the critical_fail bit, sees no V<=10 failed -> partial).
    assert classify_verdict(env) == "partial"


def test_classify_verdict_failed_when_critical_check_fails():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    assert classify_verdict(_failed_envelope()) == "failed"


def test_classify_verdict_unverifiable_with_no_checks():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import classify_verdict

    assert classify_verdict(_unverifiable_envelope()) == "unverifiable"


def test_extract_timestamp_prefers_canonical_field():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import extract_timestamp

    assert extract_timestamp(
        {"last_mining_proof_at": "2026-05-15T19:42:11Z"}
    ) == "2026-05-15T19:42:11Z"


def test_extract_timestamp_handles_epoch():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import extract_timestamp

    out = extract_timestamp({"timestamp": 1_716_000_000})
    assert out.endswith("Z") and "2024" in out


def test_extract_timing_normalizes_synonyms():
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import extract_timing

    out = extract_timing({
        "timing": {
            "chain_enum_seconds": "12.4",
            "first_nonce_s": 31,
            # first_share missing
        }
    })
    assert out["chain_enum_s"] == 12.4
    assert out["first_nonce_s"] == 31.0
    assert out["first_share_s"] is None


# ---------------------------------------------------------------------------
# 2. Stand-alone widget — no app harness
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tab_renders_proven_state_without_app():
    """Build the tab outside Textual and prove the parse + state-keeping
    works end-to-end."""
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    envelope = _proven_envelope_task_schema()
    fetcher = FakeSshFetcher(text=json.dumps(envelope))
    tab = S99VerifyTab(
        "1.2.3.4",
        ssh_fetch=fetcher,
        ssh_timeout_s=0.5,
        ssh_retries=2,
    )
    await tab._do_live_fetch()
    assert tab.verdict == "proven"
    assert tab.envelope == envelope
    assert tab.fetch_attempts == 1
    # SSH fetcher was called exactly once with the canonical remote path.
    assert fetcher.calls and fetcher.calls[0][0] == "/tmp/s99verify.json"


@pytest.mark.asyncio
async def test_tab_renders_partial_state():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    envelope = _partial_envelope()
    fetcher = FakeSshFetcher(text=json.dumps(envelope))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab._do_live_fetch()
    assert tab.verdict == "partial"


@pytest.mark.asyncio
async def test_tab_renders_failed_state():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    envelope = _failed_envelope()
    fetcher = FakeSshFetcher(text=json.dumps(envelope))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab._do_live_fetch()
    assert tab.verdict == "failed"


@pytest.mark.asyncio
async def test_tab_renders_unverifiable_state():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    envelope = _unverifiable_envelope()
    fetcher = FakeSshFetcher(text=json.dumps(envelope))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab._do_live_fetch()
    assert tab.verdict == "unverifiable"


@pytest.mark.asyncio
async def test_tab_empty_state_when_file_missing():
    """When the SSH fetch returns None every time, the tab must render
    the empty-state guidance and classify the verdict as
    ``unverifiable`` (NO PROOF ON FILE)."""
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=None)
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=2
    )
    await tab._do_live_fetch()
    assert tab.envelope is None
    assert tab.verdict == "unverifiable"
    # Bounded retry: 2 attempts were made.
    assert tab.fetch_attempts == 2


@pytest.mark.asyncio
async def test_tab_handles_malformed_json():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text="{not real json")
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab._do_live_fetch()
    assert tab.envelope is None
    assert tab.verdict == "unverifiable"


@pytest.mark.asyncio
async def test_tab_handles_ssh_exception():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=None, raise_on_call=True)
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=2
    )
    await tab._do_live_fetch()
    # Both attempts raised; tab survives and classifies as unverifiable.
    assert tab.envelope is None
    assert tab.fetch_attempts == 2
    assert tab.verdict == "unverifiable"


@pytest.mark.asyncio
async def test_tab_bounded_ssh_timeout():
    """Each SSH attempt is bounded by ``ssh_timeout_s`` via
    asyncio.wait_for. A fetcher that sleeps longer than the budget must
    timeout and the tab must move on to the next retry."""
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=None, timeout_after_n=2)
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.1, ssh_retries=2
    )
    await tab._do_live_fetch()
    # 2 attempts both timed out.
    assert tab.fetch_attempts == 2


@pytest.mark.asyncio
async def test_tab_recovers_after_first_attempt_fails():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(
        text=json.dumps(_proven_envelope_onmin_schema()),
        fail_first_n=1,
    )
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=2
    )
    await tab._do_live_fetch()
    assert tab.verdict == "proven"
    # 1st fail (None) + 2nd success.
    assert tab.fetch_attempts == 2


# ---------------------------------------------------------------------------
# 3. Refresh action re-fires the fetch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_live_fetch_re_fires_ssh():
    """Authorized live fetch twice issues two SSH reads."""
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=json.dumps(_proven_envelope_task_schema()))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab._do_live_fetch()
    first_calls = len(fetcher.calls)
    await tab._do_live_fetch()
    second_calls = len(fetcher.calls)
    assert second_calls > first_calls


@pytest.mark.asyncio
async def test_action_refresh_now_does_not_ssh():
    """The ``r`` keybind refresh is plan-only and must not SSH."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=json.dumps(_proven_envelope_onmin_schema()))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )

    class _Probe(DcentToolboxTUI):
        def compose(self):
            yield tab

    app = _Probe(seed=42, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        await tab.refresh_data()
        assert fetcher.calls == []
        tab.action_refresh_now()
        for _ in range(10):
            await pilot.pause()
        assert fetcher.calls == []


# ---------------------------------------------------------------------------
# 4. Detail screen — the 8th tab
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_detail_screen_mounts_verify_as_eighth_tab():
    """:class:`MinerDetailScreen` now exposes 8 tabs with ``s99verify`` as
    the last one. Verify all expected tab names are present and the
    Verify pane id is ``tab-s99verify``."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.data import Miner as DisplayMiner
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    app = DcentToolboxTUI(seed=42, enable_audio=False)
    miner = DisplayMiner(
        slot=0,
        name="1.2.3.4 · Antminer S19j Pro",
        hashrate_ths=104.5,
        temp_c=62,
        utilization=85,
        mining=True,
    )

    async with app.run_test() as pilot:
        await pilot.pause()
        screen = MinerDetailScreen(miner)
        await app.push_screen(screen)
        await pilot.pause()
        names = set(screen.tabs.keys())
        assert names == {
            "overview", "pools", "tuning",
            "thermal", "boards", "security", "logs", "s99verify",
        }
        # The Verify tab widget is the S99VerifyTab.
        assert isinstance(screen.tabs["s99verify"], S99VerifyTab)


@pytest.mark.asyncio
async def test_switching_to_verify_tab_does_not_silent_ssh():
    """Verify-tab refresh is plan-only. Live SSH is _do_live_fetch."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.data import Miner as DisplayMiner
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen

    app = DcentToolboxTUI(seed=42, enable_audio=False)
    miner = DisplayMiner(
        slot=0,
        name="1.2.3.4 · Antminer S19j Pro",
        hashrate_ths=0.0,
        temp_c=42,
        utilization=10,
        mining=False,
    )

    fetcher = FakeSshFetcher(text=json.dumps(_proven_envelope_onmin_schema()))

    async with app.run_test() as pilot:
        await pilot.pause()
        screen = MinerDetailScreen(miner)
        await app.push_screen(screen)
        await pilot.pause()
        # Inject our fake fetcher post-construct (the screen made a
        # default S99VerifyTab; we sub its fetcher in place).
        verify_tab = screen.tabs["s99verify"]
        verify_tab._ssh_fetch = fetcher  # type: ignore[attr-defined]
        verify_tab._ssh_timeout_s = 0.5
        verify_tab._ssh_retries = 1
        await verify_tab.refresh_data()
        assert fetcher.calls == []
        await verify_tab._do_live_fetch()
        assert fetcher.calls, "authorized live fetch never called SSH"
        assert verify_tab.verdict == "proven"


# ---------------------------------------------------------------------------
# 5. G45 — plan-only refresh + authorized live fetch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_refresh_data_does_not_ssh():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=json.dumps(_proven_envelope_task_schema()))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab.refresh_data()
    assert fetcher.calls == []
    assert tab.envelope is None
    assert tab._live_fetched is False


def test_extract_s99verify_text_ignores_plan_and_reads_live():
    from dcent_toolbox.tui.tools import ToolResult
    from dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab import (
        extract_s99verify_text,
    )

    envelope = json.dumps(_proven_envelope_task_schema())
    plan = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan",
        rows=[{"s99verify_json": envelope}],
        device_contact="none",
        targets=["1.2.3.4"],
    )
    assert extract_s99verify_text(plan) == ""
    live = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="target_observed",
        summary="ok",
        rows=[{"s99verify_json": envelope}],
        device_contact="read",
        targets=["1.2.3.4"],
    )
    assert extract_s99verify_text(live) == envelope
    failed_live = ToolResult(
        ok=False,
        proof_ladder_state="failures_present",
        proof_scope="target_observed_diagnostics_with_failures",
        summary="empty",
        rows=[{"s99verify_json": "", "success": False}],
        device_contact="read",
        targets=["1.2.3.4"],
    )
    assert extract_s99verify_text(failed_live) == ""


def test_request_authorized_live_s99verify_pushes_confirm():
    from dcent_toolbox.tui.screens.detail import MinerDetailScreen
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    class _App:
        def __init__(self) -> None:
            self.pushed: list[object] = []

        def push_screen(self, modal, cb=None):
            self.pushed.append(modal)

    class _Tab(S99VerifyTab):
        @property
        def app(self):  # type: ignore[override]
            return self._fake_app

    tab = _Tab("1.2.3.4")
    tab._fake_app = _App()
    tab.request_authorized_live("s99verify-fetch")
    assert len(tab._fake_app.pushed) == 1
    assert isinstance(tab._fake_app.pushed[0], ProofLadderConfirm)
    assert "Y Fetch live proof" in MinerDetailScreen._TAB_FOOTER_ACTIONS[
        "tab-s99verify"
    ]


def test_apply_authorized_live_s99verify_populates_and_keeps():
    from dcent_toolbox.tui.tools import ToolResult
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    envelope = _proven_envelope_task_schema()
    tab = S99VerifyTab("1.2.3.4")
    live = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="target_observed",
        summary="ok",
        rows=[{"s99verify_json": json.dumps(envelope)}],
        device_contact="read",
        targets=["1.2.3.4"],
    )
    tab._apply_authorized_live("s99verify-fetch", live)
    assert tab.verdict == "proven"
    assert tab.envelope == envelope
    tab._apply_authorized_live("s99verify-fetch", None)
    assert tab.envelope == envelope
    plan = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan",
        device_contact="none",
        targets=["1.2.3.4"],
    )
    tab._apply_authorized_live("s99verify-fetch", plan)
    assert tab.envelope == envelope
    empty_live = ToolResult(
        ok=False,
        proof_ladder_state="failures_present",
        proof_scope="target_observed_diagnostics_with_failures",
        summary="empty",
        rows=[{"s99verify_json": "", "error": "file not found or empty"}],
        device_contact="read",
        targets=["1.2.3.4"],
    )
    tab._apply_authorized_live("s99verify-fetch", empty_live)
    assert tab.envelope == envelope
    bad = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="target_observed",
        summary="bad",
        rows=[{"s99verify_json": "{not json"}],
        device_contact="read",
        targets=["1.2.3.4"],
    )
    tab._apply_authorized_live("s99verify-fetch", bad)
    assert tab.envelope == envelope


def test_authorized_empty_live_shows_empty_state_not_plan_gated():
    from dcent_toolbox.tui.tools import ToolResult
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    tab = S99VerifyTab("1.2.3.4")
    empty_live = ToolResult(
        ok=False,
        proof_ladder_state="failures_present",
        proof_scope="target_observed_diagnostics_with_failures",
        summary="empty",
        rows=[{"s99verify_json": "", "error": "file not found or empty"}],
        device_contact="read",
        targets=["1.2.3.4"],
    )
    tab._apply_authorized_live("s99verify-fetch", empty_live)
    assert tab.envelope is None
    assert tab.verdict == "unverifiable"


@pytest.mark.asyncio
async def test_plan_refresh_does_not_wipe_or_ssh_after_live():
    from dcent_toolbox.tui.widgets.detail_tabs import S99VerifyTab

    fetcher = FakeSshFetcher(text=json.dumps(_proven_envelope_task_schema()))
    tab = S99VerifyTab(
        "1.2.3.4", ssh_fetch=fetcher, ssh_timeout_s=0.5, ssh_retries=1
    )
    await tab._do_live_fetch()
    assert tab.verdict == "proven"
    assert len(fetcher.calls) == 1
    await tab.refresh_data()
    assert tab.verdict == "proven"
    assert tab.envelope is not None
    assert len(fetcher.calls) == 1


@pytest.mark.asyncio
async def test_s99verify_fetch_plan_only_does_not_ssh(monkeypatch):
    from dcent_toolbox.tui.tools import run_tool

    async def boom(*_a, **_k):
        raise AssertionError("fetch_s99verify_text must not run in plan mode")

    monkeypatch.setattr(
        "dcent_toolbox.tui.widgets.detail_tabs.s99verify_tab.fetch_s99verify_text",
        boom,
    )
    result = await run_tool(
        "s99verify-fetch", ["203.0.113.20"], {}, plan_only=True
    )
    assert result.ok is True
    assert result.device_contact == "none"
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"
