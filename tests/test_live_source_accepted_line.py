"""THE DROP on REAL hardware — LiveMinerDataSource accepted/rejected lines.

Vibe Wave V2-A (V2-C1 / V2-X2 / V2-M5). The flagship "THE DROP" feature
(accepted-share copper-flash + ``▲`` glyph + chiptune sting) was
**mock-only** before this wave: ``MockDataSource.tick_log()`` emitted the
``"accepted"`` text, but ``LiveMinerDataSource`` only ever pushed
``"<ip> hashrate=… TH/s"`` / ``"pool: …"`` lines — the per-miner
``status.accepted`` count went into ``Stats.accepted`` (a panel number)
and was **never converted into a ``kind="accepted"`` LogLine**. Both DROP
triggers (``main.py::_drain_accepted_drop`` /
``fleet_map.py::_drain_accepted_share_events``) classify on that kind, so
on a real S9 the drop was silent. The 28-test ``test_accept_drop.py``
suite is exclusively ``MockDataSource`` / synthetic ``LogLine`` → it
**structurally cannot** catch this. This file is that missing
live-source coverage.

Every test here is offline — the scanner/detector/backend-factory seams
are injected exactly as ``test_live_data_source.py`` does it. No real
miner, no real network, no real audio.

Pre-fix expectation (regression guarantee): the
``test_accepted_count_rise_emits_kind_accepted_line`` /
``test_baseline_poll_does_not_false_fire`` /
``test_rejected_only_rise_emits_kind_rejected_line`` tests **fail** on
master before the V2-A fix (the live source never emits the lines), which
is the whole point — the green mock-only suite could never hide this.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import pytest

from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner as CoreMiner,
    MinerMake,
    MinerStatus,
    PoolConfig,
)
from dcent_toolbox.tui.data import _kind_is_accepted
from dcent_toolbox.tui.sources.live import LiveMinerDataSource

try:  # V2-A adds _kind_is_rejected; resilient so the BEHAVIORAL tests
    # below still collect + fail with assertion errors (not a collection
    # ImportError) on pre-fix code — the regression-guarantee is that the
    # live source never emits the lines, proven by an assert, not by an
    # import failing.
    from dcent_toolbox.tui.data import _kind_is_rejected  # type: ignore
except ImportError:  # pragma: no cover - pre-fix shim only
    def _kind_is_rejected(kind: str, text: str) -> bool:  # type: ignore
        return kind == "rejected"


# ---------------------------------------------------------------------------
# Helpers — a fake backend whose accepted/rejected counts we can step
# ---------------------------------------------------------------------------


def _make_core_miner(ip: str) -> CoreMiner:
    return CoreMiner(
        ip=ip,
        firmware=FirmwareType.STOCK_BITMAIN,
        model="Antminer S19j Pro",
        make=MinerMake.BITMAIN,
    )


@dataclass
class StepBackend:
    """Backend whose accepted/rejected counts are driven by the test.

    ``accepted`` / ``rejected`` are read fresh on every ``get_status``
    so a test can mutate them between ``_poll_one`` calls to simulate a
    real miner landing a share between two polls.
    """

    accepted: int = 50
    rejected: int = 1
    hashrate_ghs: float = 100_000.0
    temps: list[float] = field(default_factory=lambda: [62.0])
    pool_url: str = "stratum+tcp://public-pool.io:21496"
    pool_worker: str = "bc1qexample.worker"

    async def get_info(self, miner):
        if not miner.model:
            miner.model = "Antminer S19j Pro"
        return miner

    async def get_status(self, miner):
        return MinerStatus(
            hashrate_ghs=self.hashrate_ghs,
            accepted=self.accepted,
            rejected=self.rejected,
            temps=list(self.temps),
        )

    async def get_pools(self, miner):
        return [PoolConfig(url=self.pool_url, worker=self.pool_worker)]

    async def set_pools(self, miner, pools):
        return True

    async def reboot(self, miner):
        return True

    async def get_logs(self, miner):
        return ""

    async def get_config(self, miner, key):
        return None

    async def set_config(self, miner, key, value):
        return True


def _scanner_returning(*miners):
    async def fake_scan(network, timeout=1.0, concurrency=50, identify=True):
        return list(miners)

    return fake_scan


def _detector_no_op():
    async def fake_detect(miner, password=None):
        if miner.firmware == FirmwareType.UNKNOWN:
            miner.firmware = FirmwareType.STOCK_BITMAIN
            miner.make = MinerMake.BITMAIN
        return miner

    return fake_detect


def _live_source(ip: str, backend: StepBackend) -> LiveMinerDataSource:
    miner = _make_core_miner(ip)
    return LiveMinerDataSource(
        scan_range="203.0.113.0/24",
        scanner=_scanner_returning(miner),
        detector=_detector_no_op(),
        backend_factory=lambda m: backend,
        enable_net_stats=False,
    )


def _accepted_lines(ds: LiveMinerDataSource):
    return [ln for ln in ds.log_lines() if ln.kind == "accepted"]


def _rejected_lines(ds: LiveMinerDataSource):
    return [ln for ln in ds.log_lines() if ln.kind == "rejected"]


# ---------------------------------------------------------------------------
# THE DROP fires on real hardware (V2-C1)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_baseline_poll_does_not_false_fire():
    """First poll only records the baseline — no accepted/rejected line.

    A fleet that's been mining for hours has a large standing accepted
    count; the first observation must NOT fire THE DROP.
    """
    ip = "203.0.113.139"
    backend = StepBackend(accepted=4823, rejected=14)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)

    assert _accepted_lines(ds) == [], (
        "first poll must only set the baseline, never emit a "
        "kind=accepted line for the standing count"
    )
    assert _rejected_lines(ds) == []
    # Baseline was actually recorded.
    assert ds._prev_accepted.get(ip) == 4823
    assert ds._prev_rejected.get(ip) == 14


@pytest.mark.asyncio
async def test_accepted_count_rise_emits_kind_accepted_line():
    """A rising accepted count emits exactly one kind="accepted" line.

    This is the V2-C1 fix: the live source converts the count delta into
    the canonical signal both DROP triggers consume. FAILS on pre-fix
    master (the live source never emitted an accepted line at all).
    """
    ip = "203.0.113.139"
    backend = StepBackend(accepted=50, rejected=1)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)

    # Poll 1 — baseline only.
    await ds._poll_one(ip, sem)
    assert _accepted_lines(ds) == []

    # The miner lands a share between polls.
    backend.accepted = 51
    await ds._poll_one(ip, sem)

    acc = _accepted_lines(ds)
    assert len(acc) == 1, "exactly one accepted line per count rise"
    line = acc[0]
    assert line.kind == "accepted"
    assert ip in line.text
    # The canonical classifier agrees this is THE DROP.
    assert _kind_is_accepted(line.kind, line.text) is True
    assert line.is_accepted is True
    assert line.is_rejected is False

    # A poll with no further rise does NOT re-fire.
    await ds._poll_one(ip, sem)
    assert len(_accepted_lines(ds)) == 1


@pytest.mark.asyncio
async def test_accepted_multi_delta_reports_count_and_does_not_repeat():
    """A jump of >1 still emits one line and notes the delta."""
    ip = "203.0.113.109"
    backend = StepBackend(accepted=200, rejected=0)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)  # baseline

    backend.accepted = 205  # 5 shares since last poll
    await ds._poll_one(ip, sem)

    acc = _accepted_lines(ds)
    assert len(acc) == 1
    assert "205" in acc[0].text
    assert "+5" in acc[0].text


@pytest.mark.asyncio
async def test_counter_reset_rebaselines_not_fires():
    """A counter going backwards (reboot/re-detect) re-baselines.

    It must NOT fire a bogus accepted line (negative "rise").
    """
    ip = "203.0.113.79"
    backend = StepBackend(accepted=900, rejected=3)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)  # baseline @ 900

    backend.accepted = 4  # miner rebooted, counter reset
    await ds._poll_one(ip, sem)

    assert _accepted_lines(ds) == []
    # New (lower) baseline adopted so a subsequent real rise still fires.
    assert ds._prev_accepted.get(ip) == 4
    backend.accepted = 5
    await ds._poll_one(ip, sem)
    assert len(_accepted_lines(ds)) == 1


# ---------------------------------------------------------------------------
# Rejected = SILENT visual-only (operator decision — load-bearing)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_rejected_only_rise_emits_kind_rejected_line_no_sting_no_flash(
    monkeypatch,
):
    """A rejected-only rise emits a kind="rejected" line — and NEVER a
    sting/flash.

    Operator decision (load-bearing): a rejected share is visible but
    NON-celebratory. It must:
      * emit a kind="rejected" LogLine,
      * NOT be classified as accepted (so no main/fleet DROP trigger
        ever routes it to a flash or sting),
      * never reach the audio sting helper.
    """
    ip = "203.0.113.139"
    backend = StepBackend(accepted=50, rejected=1)
    ds = _live_source(ip, backend)

    # Tripwire: if anything routed a rejected line to the audio sting,
    # this records it. trigger_sting must NOT be called for rejected.
    sting_calls: list[str] = []

    try:
        import dcent_toolbox.audio.player as _player

        monkeypatch.setattr(
            _player,
            "trigger_sting",
            lambda name="": sting_calls.append(name),
            raising=False,
        )
    except Exception:  # noqa: BLE001 — audio extra may be absent; fine
        pass

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)  # baseline

    # Only the rejected count rises (accepted unchanged).
    backend.rejected = 4
    await ds._poll_one(ip, sem)

    rej = _rejected_lines(ds)
    assert len(rej) == 1, "exactly one rejected line per rejected rise"
    line = rej[0]
    assert line.kind == "rejected"
    assert ip in line.text

    # Hard guarantee: a rejected line is NEVER the drop.
    assert line.is_accepted is False
    assert _kind_is_accepted(line.kind, line.text) is False
    assert line.is_rejected is True
    assert _kind_is_rejected(line.kind, line.text) is True

    # No accepted line was emitted, and no sting was rung.
    assert _accepted_lines(ds) == []
    assert sting_calls == [], (
        "rejected share is SILENT visual-only — it must never ring "
        "the accepted-share sting"
    )


@pytest.mark.asyncio
async def test_accepted_and_rejected_both_rise_only_accepted_line():
    """If accepted AND rejected both rise in the same poll, the accepted
    line wins and no separate rejected line is spammed.

    The accepted event is the celebratory one; suppressing the
    redundant rejected line keeps the buffer (and THE DROP) clean.
    """
    ip = "203.0.113.109"
    backend = StepBackend(accepted=10, rejected=2)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)  # baseline

    backend.accepted = 11
    backend.rejected = 3
    await ds._poll_one(ip, sem)

    assert len(_accepted_lines(ds)) == 1
    assert _rejected_lines(ds) == []


@pytest.mark.asyncio
async def test_rejected_render_glyph_and_is_not_accepted():
    """The emitted rejected line renders the distinct ✕ glyph (non-color
    a11y signal) and never the accepted ▲."""
    ip = "203.0.113.79"
    backend = StepBackend(accepted=0, rejected=0)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)  # baseline @ 0/0

    backend.rejected = 1
    await ds._poll_one(ip, sem)

    rej = _rejected_lines(ds)
    assert len(rej) == 1
    rendered = rej[0].render().plain
    assert "✕" in rendered
    assert "▲" not in rendered


# ---------------------------------------------------------------------------
# The hashrate/pool lines still emit (no regression to the existing path)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_hashrate_and_pool_lines_still_emitted():
    """V2-A is additive — the pre-existing hashrate / pool log lines
    must still be pushed by a successful poll."""
    ip = "203.0.113.139"
    backend = StepBackend(accepted=50, rejected=1)
    ds = _live_source(ip, backend)

    await ds._run_discovery()
    sem = asyncio.Semaphore(1)
    await ds._poll_one(ip, sem)

    blob = "\n".join(ln.text for ln in ds.log_lines())
    assert "hashrate=" in blob
    assert "pool:" in blob
