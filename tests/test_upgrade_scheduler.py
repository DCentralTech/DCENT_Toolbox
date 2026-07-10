"""Tests for the Supremacy S5-05 AutoUpgrade scheduler.

Coverage:

- Window randomisation stays inside `[window_start, window_end]`
  (with jitter still bounded to window).
- `max_concurrent` is never exceeded by `pick_due_targets`.
- `pick_due_targets` only returns targets whose fire time has
  passed.
- State machine: `pending → in_progress → done | failed | rolled_back`.
- `cancel` works at job + target granularity.
- `run-due` is idempotent — running it twice doesn't double-fire.
- Executor delegates to `core/installer.py` (we monkeypatch the
  installer surface to confirm it's called and to drive failure
  paths).
- A failed `execute_install` lands the target in `failed`.
- `package_load failed` mid-run-due still marks targets `failed`
  cleanly.
"""

from __future__ import annotations

import asyncio
import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

import pytest

from dcent_toolbox.core.upgrade import (
    ScheduleStore,
    UpgradeJob,
    UpgradeSchedule,
    UpgradeState,
    UpgradeTarget,
    compute_fire_time,
    pick_due_targets,
)
from dcent_toolbox.core.upgrade import executor as executor_mod
from dcent_toolbox.core.upgrade.executor import (
    run_due_targets,
    run_upgrade_target,
)


# ---------------------------------------------------------------------
# Window randomisation
# ---------------------------------------------------------------------


def test_compute_fire_time_inside_window_no_jitter():
    rng = random.Random(42)
    fixed_now = datetime(2026, 5, 15, 12, 0, 0)
    samples = [
        compute_fire_time(
            "22:00", "23:00",
            jitter_minutes=0, now=fixed_now, rng=rng,
        )
        for _ in range(50)
    ]
    for s in samples:
        # All within 22:00 - 22:59:59 of either today or tomorrow.
        hh = s.hour
        assert hh == 22, f"got hour {hh}, sample {s}"


def test_compute_fire_time_jitter_stays_in_window():
    rng = random.Random(123)
    fixed_now = datetime(2026, 5, 15, 12, 0, 0)
    samples = [
        compute_fire_time(
            "22:00", "23:00",
            jitter_minutes=30, now=fixed_now, rng=rng,
        )
        for _ in range(100)
    ]
    # Window is exactly 1 hour wide. Jitter is bounded to window
    # bounds, so the hour bucket must remain 22:XX even when jitter
    # would push outside.
    for s in samples:
        assert s.hour == 22


def test_compute_fire_time_wraps_around_midnight():
    rng = random.Random(7)
    fixed_now = datetime(2026, 5, 15, 23, 30, 0)
    fire = compute_fire_time(
        "23:00", "01:00",
        jitter_minutes=0, now=fixed_now, rng=rng,
    )
    # Fire must be after `now`. Pre-midnight slot is in the past (now
    # is 23:30 already → 23:00-23:30 already gone), so picks before
    # 23:30 today wrap to tomorrow.
    assert fire >= fixed_now


def test_compute_fire_time_past_pushes_to_tomorrow():
    rng = random.Random(0)
    fixed_now = datetime(2026, 5, 15, 23, 0, 0)
    fire = compute_fire_time(
        "08:00", "10:00",
        jitter_minutes=0, now=fixed_now, rng=rng,
    )
    # 08:00-10:00 today is already in the past → must be tomorrow.
    assert fire.day == 16
    assert fire.hour in (8, 9)


# ---------------------------------------------------------------------
# pick_due_targets — max_concurrent + due detection
# ---------------------------------------------------------------------


def _build_job(
    targets: list[UpgradeTarget],
    max_concurrent: int = 2,
    pkg_path: str = "/tmp/p.tar",
) -> UpgradeJob:
    return UpgradeJob(
        job_id="job-1",
        pkg_path=pkg_path,
        window_start="00:00",
        window_end="23:59",
        max_concurrent=max_concurrent,
        targets=targets,
    )


def test_pick_due_targets_respects_max_concurrent():
    now = datetime(2026, 5, 15, 12, 0, 0)
    past = (now - timedelta(minutes=5)).isoformat(timespec="seconds")
    targets = [
        UpgradeTarget(ip=f"10.0.0.{i}", fire_time_iso=past)
        for i in range(1, 6)  # 5 pending, all due
    ]
    job = _build_job(targets, max_concurrent=2)
    due = pick_due_targets(job, now=now)
    assert len(due) == 2


def test_pick_due_targets_accounts_for_in_progress():
    now = datetime(2026, 5, 15, 12, 0, 0)
    past = (now - timedelta(minutes=5)).isoformat(timespec="seconds")
    targets = [
        UpgradeTarget(ip="10.0.0.1", state=UpgradeState.IN_PROGRESS, fire_time_iso=past),
        UpgradeTarget(ip="10.0.0.2", state=UpgradeState.PENDING, fire_time_iso=past),
        UpgradeTarget(ip="10.0.0.3", state=UpgradeState.PENDING, fire_time_iso=past),
    ]
    job = _build_job(targets, max_concurrent=2)
    due = pick_due_targets(job, now=now)
    # 2 in-flight slots total, 1 already in_progress → only 1 due.
    assert len(due) == 1


def test_pick_due_targets_skips_future_fire_times():
    now = datetime(2026, 5, 15, 12, 0, 0)
    future = (now + timedelta(hours=1)).isoformat(timespec="seconds")
    past = (now - timedelta(minutes=5)).isoformat(timespec="seconds")
    targets = [
        UpgradeTarget(ip="10.0.0.1", fire_time_iso=future),
        UpgradeTarget(ip="10.0.0.2", fire_time_iso=past),
    ]
    job = _build_job(targets, max_concurrent=5)
    due = pick_due_targets(job, now=now)
    assert [t.ip for t in due] == ["10.0.0.2"]


def test_pick_due_targets_skips_non_pending():
    now = datetime(2026, 5, 15, 12, 0, 0)
    past = (now - timedelta(minutes=5)).isoformat(timespec="seconds")
    targets = [
        UpgradeTarget(ip="10.0.0.1", state=UpgradeState.DONE, fire_time_iso=past),
        UpgradeTarget(ip="10.0.0.2", state=UpgradeState.FAILED, fire_time_iso=past),
        UpgradeTarget(ip="10.0.0.3", state=UpgradeState.PENDING, fire_time_iso=past),
    ]
    job = _build_job(targets, max_concurrent=5)
    due = pick_due_targets(job, now=now)
    assert [t.ip for t in due] == ["10.0.0.3"]


# ---------------------------------------------------------------------
# ScheduleStore persistence + state machine
# ---------------------------------------------------------------------


def test_store_add_job_persists_and_loads(tmp_path: Path):
    store = ScheduleStore(tmp_path / "schedule.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1", "10.0.0.2"],
        window_start="22:00",
        window_end="23:00",
        max_concurrent=2,
    )
    reload = ScheduleStore(tmp_path / "schedule.json").load()
    assert len(reload.jobs) == 1
    j = reload.jobs[0]
    assert j.job_id == job.job_id
    assert j.pkg_path == "/tmp/p.tar"
    assert len(j.targets) == 2
    for t in j.targets:
        assert t.state == UpgradeState.PENDING
        assert t.fire_time_iso  # populated


def test_store_add_job_rejects_empty_targets(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    with pytest.raises(ValueError, match="at least one target"):
        store.add_job(
            pkg_path="/tmp/p.tar",
            targets=[],
            window_start="22:00",
            window_end="23:00",
        )


def test_store_add_job_rejects_bad_window(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    with pytest.raises(ValueError):
        store.add_job(
            pkg_path="/tmp/p.tar",
            targets=["10.0.0.1"],
            window_start="25:99",
            window_end="23:00",
        )


def test_store_add_job_rejects_zero_max_concurrent(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    with pytest.raises(ValueError, match="max_concurrent"):
        store.add_job(
            pkg_path="/tmp/p.tar",
            targets=["10.0.0.1"],
            window_start="22:00",
            window_end="23:00",
            max_concurrent=0,
        )


def test_store_cancel_job_marks_pending_failed(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1", "10.0.0.2"],
        window_start="22:00",
        window_end="23:00",
    )
    assert store.cancel_job(job.job_id) is True
    reload = store.load()
    j = reload.jobs[0]
    for t in j.targets:
        assert t.state == UpgradeState.FAILED
        assert "cancelled" in t.error.lower()


def test_store_cancel_target_marks_pending_failed(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1", "10.0.0.2"],
        window_start="22:00",
        window_end="23:00",
    )
    cancelled = store.cancel_target("10.0.0.1")
    assert cancelled == 1
    reload = store.load()
    j = reload.jobs[0]
    by_ip = {t.ip: t for t in j.targets}
    assert by_ip["10.0.0.1"].state == UpgradeState.FAILED
    assert by_ip["10.0.0.2"].state == UpgradeState.PENDING


def test_store_update_target_drives_state_machine(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1"],
        window_start="22:00",
        window_end="23:00",
    )
    assert store.update_target(
        job.job_id, "10.0.0.1",
        state=UpgradeState.IN_PROGRESS,
    ) is True
    j = store.load().jobs[0]
    t = j.targets[0]
    assert t.state == UpgradeState.IN_PROGRESS
    assert t.started_at_iso != ""

    assert store.update_target(
        job.job_id, "10.0.0.1",
        state=UpgradeState.DONE, detail="ok",
    ) is True
    j = store.load().jobs[0]
    t = j.targets[0]
    assert t.state == UpgradeState.DONE
    assert t.finished_at_iso != ""
    assert t.detail == "ok"


def test_store_load_missing_file_returns_empty_schedule(tmp_path: Path):
    store = ScheduleStore(tmp_path / "missing.json")
    sched = store.load()
    assert isinstance(sched, UpgradeSchedule)
    assert sched.jobs == []


def test_store_load_corrupt_file_returns_empty_schedule(tmp_path: Path):
    p = tmp_path / "corrupt.json"
    p.write_text("{ this is not json")
    store = ScheduleStore(p)
    sched = store.load()
    assert sched.jobs == []


# ---------------------------------------------------------------------
# Executor — delegates to core/installer.py
# ---------------------------------------------------------------------


class _FakePlan:
    def __init__(self, blocked=False, outcome="supported"):
        self.is_blocked = blocked
        self.blockers: list[str] = []
        self.planner_outcome = outcome


class _FakeResult:
    def __init__(self, success: bool, error: str = ""):
        self.success = success
        self.error = error


@pytest.fixture
def fake_package(monkeypatch):
    """Patch InstallPackage.load to return a sentinel object."""
    class _FakePkg:
        pass
    monkeypatch.setattr(
        "dcent_toolbox.core.install_package.InstallPackage.load",
        lambda p: _FakePkg(),
    )
    return _FakePkg


@pytest.mark.asyncio
async def test_executor_delegates_to_installer(tmp_path: Path, fake_package, monkeypatch):
    store = ScheduleStore(tmp_path / "s.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1"],
        window_start="22:00",
        window_end="23:00",
    )
    target = store.load().jobs[0].targets[0]

    create_calls: list[str] = []
    execute_calls: list[str] = []

    async def fake_create_plan(miner, package, password=""):
        create_calls.append(miner.ip)
        return _FakePlan()

    async def fake_execute(miner, plan, package, password):
        execute_calls.append(miner.ip)
        return _FakeResult(success=True)

    final = await run_upgrade_target(
        target, job,
        store=store,
        password="",
        create_plan_fn=fake_create_plan,
        execute_install_fn=fake_execute,
    )
    assert final == UpgradeState.DONE
    assert create_calls == ["10.0.0.1"]
    assert execute_calls == ["10.0.0.1"]
    j = store.load().jobs[0]
    assert j.targets[0].state == UpgradeState.DONE


@pytest.mark.asyncio
async def test_executor_planner_blocked_marks_failed(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1"],
        window_start="22:00",
        window_end="23:00",
    )
    target = store.load().jobs[0].targets[0]

    blocked_plan = _FakePlan(blocked=True)
    blocked_plan.blockers = ["dsPIC fw=0x86 refused"]

    async def fake_create_plan(miner, package, password=""):
        return blocked_plan

    async def must_not_execute(miner, plan, package, password):
        raise AssertionError("execute_install must NOT run on a blocked plan")

    final = await run_upgrade_target(
        target, job,
        store=store,
        create_plan_fn=fake_create_plan,
        execute_install_fn=must_not_execute,
    )
    assert final == UpgradeState.FAILED
    j = store.load().jobs[0]
    assert "planner refused" in j.targets[0].error
    assert "dsPIC fw=0x86" in j.targets[0].error


@pytest.mark.asyncio
async def test_executor_failure_lands_failed_state(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1"],
        window_start="22:00",
        window_end="23:00",
    )
    target = store.load().jobs[0].targets[0]

    async def fake_create_plan(miner, package, password=""):
        return _FakePlan()

    async def fake_execute(miner, plan, package, password):
        return _FakeResult(success=False, error="stage1 nandwrite failed")

    final = await run_upgrade_target(
        target, job,
        store=store,
        create_plan_fn=fake_create_plan,
        execute_install_fn=fake_execute,
    )
    assert final == UpgradeState.FAILED
    j = store.load().jobs[0]
    assert "nandwrite" in j.targets[0].error


@pytest.mark.asyncio
async def test_executor_create_plan_raises_marks_failed(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1"],
        window_start="22:00",
        window_end="23:00",
    )
    target = store.load().jobs[0].targets[0]

    async def boom(*a, **kw):
        raise RuntimeError("SSH unreachable")

    async def must_not_execute(*a, **kw):
        raise AssertionError("not reachable")

    final = await run_upgrade_target(
        target, job,
        store=store,
        create_plan_fn=boom,
        execute_install_fn=must_not_execute,
    )
    assert final == UpgradeState.FAILED
    j = store.load().jobs[0]
    assert "SSH unreachable" in j.targets[0].error


# ---------------------------------------------------------------------
# run_due_targets idempotency + package-load failure
# ---------------------------------------------------------------------


@pytest.mark.asyncio
async def test_run_due_targets_is_idempotent(tmp_path: Path, monkeypatch):
    store = ScheduleStore(tmp_path / "s.json")
    # Force fire times into the past so they're due immediately.
    job = store.add_job(
        pkg_path="/tmp/p.tar",
        targets=["10.0.0.1", "10.0.0.2"],
        window_start="22:00",
        window_end="23:00",
        max_concurrent=2,
    )
    # Rewrite fire times to be in the past.
    sched = store.load()
    past = (datetime.now() - timedelta(minutes=5)).isoformat(timespec="seconds")
    for t in sched.jobs[0].targets:
        t.fire_time_iso = past
    store.save(sched)

    class _FakePkg:
        pass

    create_calls: list[str] = []
    execute_calls: list[str] = []

    async def fake_create_plan(miner, package, password=""):
        create_calls.append(miner.ip)
        return _FakePlan()

    async def fake_execute(miner, plan, package, password):
        execute_calls.append(miner.ip)
        return _FakeResult(success=True)

    fired_first = await run_due_targets(
        store=store,
        password="",
        create_plan_fn=fake_create_plan,
        execute_install_fn=fake_execute,
        package_loader=lambda p: _FakePkg(),
    )
    assert len(fired_first) == 2
    assert all(s == UpgradeState.DONE for (_, _, s) in fired_first)

    # Second run: zero targets remain pending, so zero new fires.
    fired_second = await run_due_targets(
        store=store,
        password="",
        create_plan_fn=fake_create_plan,
        execute_install_fn=fake_execute,
        package_loader=lambda p: _FakePkg(),
    )
    assert fired_second == []
    # And the installer was not called again.
    assert create_calls.count("10.0.0.1") == 1
    assert execute_calls.count("10.0.0.1") == 1


@pytest.mark.asyncio
async def test_run_due_targets_package_load_failure_marks_targets_failed(
    tmp_path: Path,
):
    store = ScheduleStore(tmp_path / "s.json")
    store.add_job(
        pkg_path="/tmp/missing.tar",
        targets=["10.0.0.1"],
        window_start="22:00",
        window_end="23:00",
    )
    sched = store.load()
    past = (datetime.now() - timedelta(minutes=5)).isoformat(timespec="seconds")
    for t in sched.jobs[0].targets:
        t.fire_time_iso = past
    store.save(sched)

    def bad_loader(path: str):
        raise FileNotFoundError(f"no such file: {path}")

    async def must_not_run(*a, **kw):
        raise AssertionError("installer must not run on package load failure")

    fired = await run_due_targets(
        store=store,
        password="",
        create_plan_fn=must_not_run,
        execute_install_fn=must_not_run,
        package_loader=bad_loader,
    )
    assert [s for (_, _, s) in fired] == [UpgradeState.FAILED]
    j = store.load().jobs[0]
    assert j.targets[0].state == UpgradeState.FAILED
    assert "package load failed" in j.targets[0].error


@pytest.mark.asyncio
async def test_run_due_targets_max_concurrent_never_exceeded(tmp_path: Path):
    store = ScheduleStore(tmp_path / "s.json")
    store.add_job(
        pkg_path="/tmp/p.tar",
        targets=[f"10.0.0.{i}" for i in range(1, 6)],
        window_start="22:00",
        window_end="23:00",
        max_concurrent=2,
    )
    # Force every fire time into the past.
    sched = store.load()
    past = (datetime.now() - timedelta(minutes=5)).isoformat(timespec="seconds")
    for t in sched.jobs[0].targets:
        t.fire_time_iso = past
    store.save(sched)

    class _FakePkg:
        pass

    in_flight = 0
    max_in_flight = 0
    lock = asyncio.Lock()

    async def fake_create_plan(miner, package, password=""):
        return _FakePlan()

    async def fake_execute(miner, plan, package, password):
        nonlocal in_flight, max_in_flight
        async with lock:
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
        await asyncio.sleep(0.01)
        async with lock:
            in_flight -= 1
        return _FakeResult(success=True)

    await run_due_targets(
        store=store,
        password="",
        create_plan_fn=fake_create_plan,
        execute_install_fn=fake_execute,
        package_loader=lambda p: _FakePkg(),
    )
    # Per the scheduler contract, only `max_concurrent` (2) should be
    # picked + run in one run-due call. Subsequent calls fire the next
    # batch.
    assert max_in_flight <= 2, f"executor exceeded max_concurrent: {max_in_flight}"
