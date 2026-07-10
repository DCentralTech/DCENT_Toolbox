"""Tests for the shared ``_invoke`` helpers: namespace builder, JSON parsing,
safeguard warning, semaphore enforcement.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from dcent_toolbox.tui.tools import _invoke
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    get_global_semaphore,
    parse_json_results,
    set_global_concurrency,
)


# ---------------------------------------------------------------------------
# Namespace builder
# ---------------------------------------------------------------------------


def test_build_namespace_defaults_present() -> None:
    ns = build_namespace()
    assert ns.output_format == "json"
    assert ns.yes is False
    assert ns.concurrency == 10
    assert ns.dry_run is False
    assert ns.password is None


def test_build_namespace_overrides() -> None:
    ns = build_namespace(foo=42, dry_run=True, output_format="csv")
    assert ns.foo == 42
    assert ns.dry_run is True
    assert ns.output_format == "csv"


# ---------------------------------------------------------------------------
# JSON parsing
# ---------------------------------------------------------------------------


def test_parse_json_results_envelope() -> None:
    text = json.dumps({"results": [{"ip": "1.2.3.4", "success": True}]})
    rows = parse_json_results(text)
    assert rows == [{"ip": "1.2.3.4", "success": True}]


def test_parse_json_results_empty_string() -> None:
    assert parse_json_results("") == []


def test_parse_json_results_mixed_text() -> None:
    text = (
        "Plain banner line\n"
        + json.dumps({"results": [{"ip": "10.0.0.1"}]})
        + "\nTrailing chatter"
    )
    rows = parse_json_results(text)
    assert rows and rows[0]["ip"] == "10.0.0.1"


def test_parse_json_results_top_level_list() -> None:
    text = json.dumps([{"name": "x"}, {"name": "y"}])
    rows = parse_json_results(text)
    assert rows == [{"name": "x"}, {"name": "y"}]


# ---------------------------------------------------------------------------
# State derivation
# ---------------------------------------------------------------------------


def test_derive_states_falls_back_when_empty() -> None:
    state, scope, ok = derive_states([], fallback_state="dry_run_ready",
                                     fallback_scope="not_target_contacted")
    assert state == "dry_run_ready"
    assert scope == "not_target_contacted"
    assert ok is False


def test_derive_states_picks_from_rows() -> None:
    rows = [{"proof_ladder_state": "completed", "proof_scope": "target_observed",
             "success": True}]
    state, scope, ok = derive_states(rows, fallback_state="x", fallback_scope="y")
    assert state == "completed"
    assert scope == "target_observed"
    assert ok is True


def test_derive_states_anyfail_means_not_ok() -> None:
    rows = [
        {"proof_ladder_state": "completed", "success": True},
        {"proof_ladder_state": "failed", "success": False},
    ]
    _, _, ok = derive_states(rows, fallback_state="x", fallback_scope="y")
    assert ok is False


# ---------------------------------------------------------------------------
# Wave-4 audit MED-5 — envelope-level proof_scope fallback
# ---------------------------------------------------------------------------


def test_derive_states_consumes_envelope_when_rows_empty() -> None:
    """When rows is empty but the envelope has top-level proof_scope /
    scan_state, prefer those over the wrapper's hardcoded fallback.
    """
    envelope = {
        "scan_state": "scan_completed",
        "proof_scope": "network_observed",
    }
    state, scope, ok = derive_states(
        [],
        fallback_state="dry_run_ready",
        fallback_scope="not_target_contacted",
        envelope=envelope,
    )
    assert state == "scan_completed"
    assert scope == "network_observed"
    # Top-level success defaults to False (we don't make assumptions).
    assert ok is False


def test_derive_states_envelope_does_not_override_row_data() -> None:
    """When rows ARE present, their per-row state wins."""
    envelope = {"proof_scope": "envelope_scope"}
    rows = [{"proof_ladder_state": "completed", "proof_scope": "row_scope",
             "success": True}]
    state, scope, _ = derive_states(
        rows,
        fallback_state="x",
        fallback_scope="y",
        envelope=envelope,
    )
    assert state == "completed"
    assert scope == "row_scope"


def test_parse_envelope_and_rows_extracts_both() -> None:
    from dcent_toolbox.tui.tools._invoke import parse_envelope_and_rows

    text = json.dumps({
        "scan_state": "scan_completed",
        "proof_scope": "network_observed",
        "results": [{"ip": "1.2.3.4", "success": True}],
    })
    envelope, rows = parse_envelope_and_rows(text)
    assert envelope["scan_state"] == "scan_completed"
    assert envelope["proof_scope"] == "network_observed"
    assert rows == [{"ip": "1.2.3.4", "success": True}]


def test_parse_envelope_and_rows_returns_envelope_without_rows() -> None:
    from dcent_toolbox.tui.tools._invoke import parse_envelope_and_rows

    text = json.dumps({
        "proof_scope": "network_observed",
        "results": [],
    })
    envelope, rows = parse_envelope_and_rows(text)
    assert envelope["proof_scope"] == "network_observed"
    assert rows == []


# ---------------------------------------------------------------------------
# Safeguard warning (lab unit host)
# ---------------------------------------------------------------------------


def test_safeguard_warning_fires_for_78() -> None:
    lines: list[str] = []
    emit_safeguard_warning(["192.168.1.78"], "destructive", lines.append)
    assert lines and "192.168.1.78" in lines[0]
    assert "[safeguard]" in lines[0]


def test_safeguard_warning_silent_for_non_78() -> None:
    lines: list[str] = []
    emit_safeguard_warning(["10.0.0.1"], "destructive", lines.append)
    assert lines == []


def test_safeguard_warning_silent_for_read() -> None:
    lines: list[str] = []
    emit_safeguard_warning(["192.168.1.78"], "read", lines.append)
    assert lines == []


def test_safeguard_warning_silent_when_no_callback() -> None:
    # Just shouldn't crash.
    emit_safeguard_warning(["192.168.1.78"], "destructive", None)


def test_safeguard_warning_fires_for_lab_risk() -> None:
    lines: list[str] = []
    emit_safeguard_warning(["192.168.1.78"], "lab", lines.append)
    assert lines and "192.168.1.78" in lines[0]


# ---------------------------------------------------------------------------
# Global semaphore concurrency
# ---------------------------------------------------------------------------


def test_set_global_concurrency_rejects_zero() -> None:
    with pytest.raises(ValueError):
        set_global_concurrency(0)


def test_set_global_concurrency_replaces_semaphore() -> None:
    set_global_concurrency(4)
    sem = get_global_semaphore()
    # Implementation detail check: locking 4 times in a row should not block;
    # locking a 5th time when none have been released should be pending.
    async def go() -> bool:
        held = []
        for _ in range(4):
            await sem.acquire()
            held.append(True)
        # 5th acquire should block — wait with a short timeout.
        try:
            await asyncio.wait_for(sem.acquire(), timeout=0.05)
            blocked = False
        except asyncio.TimeoutError:
            blocked = True
        for _ in held:
            sem.release()
        return blocked

    assert asyncio.run(go()) is True
    set_global_concurrency(8)  # restore default for other tests


def test_call_cli_handler_captures_stdout() -> None:
    log_lines: list[str] = []

    def handler(_ns) -> None:
        print("first")
        print("second")

    async def go() -> str:
        return await call_cli_handler(handler, build_namespace(),
                                      on_log=log_lines.append)

    captured = asyncio.run(go())
    assert "first" in captured
    assert "second" in captured
    assert "first" in log_lines and "second" in log_lines
