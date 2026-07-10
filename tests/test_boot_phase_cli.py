"""W13.D3 — Tests for ``dcent boot-phase``.

All tests mock ``httpx.get`` so no live miner contact happens. Watch
mode tests use ``--max-iterations`` to bound the polling loop and a
fake ``time.sleep`` to keep the test runtime negligible.
"""

from __future__ import annotations

import argparse
import json

import httpx as _httpx
import pytest

from dcent_toolbox.cli.commands import boot_phase as bp_cmd


def _make_args(
    miner_ip: str,
    *,
    watch: bool = False,
    interval: float = 0.001,
    timeout: float = 5.0,
    port: int = 8080,
    max_iterations: int = 0,
    fmt: str = "json",
) -> argparse.Namespace:
    return argparse.Namespace(
        miner_ip=miner_ip,
        watch=watch,
        interval=interval,
        timeout=timeout,
        port=port,
        max_iterations=max_iterations,
        output_format=fmt,
    )


class _MockResp:
    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


# ---------------------------------------------------------------------------
# one-shot
# ---------------------------------------------------------------------------


def test_boot_phase_fetches_api_endpoint(monkeypatch, capsys):
    """One-shot fetch hits /api/boot/phase and reports the substate."""
    captured = {}

    def fake_get(url, timeout=None):
        captured["url"] = url
        captured["timeout"] = timeout
        return _MockResp({"substate": "asic_enum", "detail": "chain 7 of 3"})

    monkeypatch.setattr(bp_cmd.httpx, "get", fake_get)

    args = _make_args("192.168.1.99", fmt="json")
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 0
    assert captured["url"] == "http://192.168.1.99:8080/api/boot/phase"
    payload = json.loads(capsys.readouterr().out)
    assert payload["device_contact"] == "get_only"
    assert payload["dcentrald_reachable"] is True
    assert payload["payload"]["substate"] == "asic_enum"


def test_boot_phase_handles_dcentrald_down_gracefully(monkeypatch, capsys):
    """HTTP error → exit 2 + JSON shows ``dcentrald_reachable: false``."""

    def fake_get(url, timeout=None):
        raise _httpx.ConnectError("connection refused")

    monkeypatch.setattr(bp_cmd.httpx, "get", fake_get)

    args = _make_args("10.0.0.99", fmt="json")
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["device_contact"] == "get_only"
    assert payload["dcentrald_reachable"] is False
    assert "connection refused" in payload["error"]


def test_boot_phase_accepts_phase_field_alias(monkeypatch, capsys):
    """Endpoint may return ``{"phase": "..."}`` instead of ``substate``."""

    def fake_get(url, timeout=None):
        return _MockResp({"phase": "stratum_connect"})

    monkeypatch.setattr(bp_cmd.httpx, "get", fake_get)

    args = _make_args("192.168.1.50", fmt="json")
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    # The CLI passes through the raw payload + extracts substate from
    # either field; the JSON shape just preserves what the daemon sent.
    assert payload["payload"]["phase"] == "stratum_connect"


# ---------------------------------------------------------------------------
# watch
# ---------------------------------------------------------------------------


def test_boot_phase_watch_polls_until_mining(monkeypatch, capsys):
    """Watch loop iterates through transitions and exits 0 on 'mining'."""
    sequence = iter([
        {"substate": "starting"},
        {"substate": "psu_init"},
        {"substate": "asic_enum"},
        {"substate": "mining"},
    ])

    def fake_get(url, timeout=None):
        return _MockResp(next(sequence))

    sleeps: list[float] = []

    def fake_sleep(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(bp_cmd.httpx, "get", fake_get)
    monkeypatch.setattr(bp_cmd.time, "sleep", fake_sleep)

    args = _make_args(
        "192.168.1.42",
        watch=True,
        interval=0.5,
        max_iterations=10,
        fmt="json",
    )
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 0

    # JSON watch emits one row per transition; we expect 4 transitions
    # (starting / psu_init / asic_enum / mining).
    out = capsys.readouterr().out.strip().splitlines()
    parsed = [json.loads(line) for line in out]
    substates = [row["substate"] for row in parsed]
    assert substates == ["starting", "psu_init", "asic_enum", "mining"]
    for row in parsed:
        assert row["device_contact"] == "get_only"
        assert row["dcentrald_reachable"] is True

    # Slept between polls (at least 3 times for 4 fetches).
    assert len(sleeps) >= 3
    assert all(s == 0.5 for s in sleeps)


def test_boot_phase_watch_exits_nonzero_on_error_substate(monkeypatch, capsys):
    """Terminal 'error' substate exits 1."""
    sequence = iter([
        {"substate": "starting"},
        {"substate": "error", "detail": "PIC heartbeat lost"},
    ])

    monkeypatch.setattr(
        bp_cmd.httpx, "get", lambda url, timeout=None: _MockResp(next(sequence))
    )
    monkeypatch.setattr(bp_cmd.time, "sleep", lambda s: None)

    args = _make_args("192.168.1.42", watch=True, max_iterations=10, fmt="json")
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 1


def test_boot_phase_watch_max_iterations_safety_cap(monkeypatch, capsys):
    """``--max-iterations`` exits 3 when reached without terminal."""

    def fake_get(url, timeout=None):
        return _MockResp({"substate": "psu_init"})

    monkeypatch.setattr(bp_cmd.httpx, "get", fake_get)
    monkeypatch.setattr(bp_cmd.time, "sleep", lambda s: None)

    args = _make_args(
        "192.168.1.42",
        watch=True,
        max_iterations=3,
        fmt="json",
    )
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 3


def test_boot_phase_watch_handles_dcentrald_down(monkeypatch, capsys):
    """Errors during watch are surfaced as JSON rows with reachable=False."""
    calls = {"n": 0}

    def fake_get(url, timeout=None):
        calls["n"] += 1
        if calls["n"] == 1:
            raise _httpx.ConnectError("refused")
        return _MockResp({"substate": "mining"})

    monkeypatch.setattr(bp_cmd.httpx, "get", fake_get)
    monkeypatch.setattr(bp_cmd.time, "sleep", lambda s: None)

    args = _make_args("192.168.1.42", watch=True, max_iterations=5, fmt="json")
    with pytest.raises(SystemExit) as exc:
        bp_cmd.run(args)
    assert exc.value.code == 0

    rows = [json.loads(line) for line in capsys.readouterr().out.strip().splitlines()]
    assert rows[0]["dcentrald_reachable"] is False
    assert rows[-1]["substate"] == "mining"
    assert rows[-1]["dcentrald_reachable"] is True


# ---------------------------------------------------------------------------
# Subcommand registration smoke test
# ---------------------------------------------------------------------------


def test_boot_phase_subcommand_registers():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    bp_cmd.register(sub)
    assert "boot-phase" in sub.choices
