# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Schedule store + per-target state machine for AutoUpgrade.

JSON-on-disk store at `~/.dcent/upgrade-schedule.json`. Holds one or
more [`UpgradeJob`] entries; each job carries a CIDR/IP target list,
a window (HH:MM-HH:MM local time), jitter, max-concurrent, and a
[`UpgradeState`] per target.

The scheduler is deliberately stateless beyond JSON I/O — it does NOT
contact miners. Per-target install execution is handed off to
`upgrade.executor.run_upgrade_target`, which reuses
`core/installer.py`.

D-Central Technologies, 2026
"""

from __future__ import annotations

import json
import random
import time
import uuid
from dataclasses import dataclass, asdict, field
from datetime import datetime, time as dtime, timedelta
from enum import Enum
from pathlib import Path
from typing import Iterable, Optional


# JSON persistence path — `~/.dcent/upgrade-schedule.json` per scope.
DEFAULT_SCHEDULE_PATH = Path.home() / ".dcent" / "upgrade-schedule.json"


class UpgradeState(str, Enum):
    """Per-target upgrade state machine.

    pending → in_progress → done | failed | rolled_back
    """

    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


@dataclass
class UpgradeTarget:
    """A single per-IP scheduled upgrade slot."""

    ip: str
    state: UpgradeState = UpgradeState.PENDING
    fire_time_iso: str = ""  # uniform-random within window, computed at schedule time
    started_at_iso: str = ""
    finished_at_iso: str = ""
    error: str = ""
    detail: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["state"] = self.state.value
        return d

    @staticmethod
    def from_dict(d: dict) -> "UpgradeTarget":
        return UpgradeTarget(
            ip=d["ip"],
            state=UpgradeState(d.get("state", "pending")),
            fire_time_iso=d.get("fire_time_iso", ""),
            started_at_iso=d.get("started_at_iso", ""),
            finished_at_iso=d.get("finished_at_iso", ""),
            error=d.get("error", ""),
            detail=d.get("detail", ""),
        )


@dataclass
class UpgradeJob:
    """One scheduled upgrade campaign — a pkg + a target list + window."""

    job_id: str
    pkg_path: str
    window_start: str  # "HH:MM"
    window_end: str    # "HH:MM"
    jitter_minutes: int = 0
    max_concurrent: int = 1
    created_at_iso: str = ""
    targets: list[UpgradeTarget] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "job_id": self.job_id,
            "pkg_path": self.pkg_path,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "jitter_minutes": self.jitter_minutes,
            "max_concurrent": self.max_concurrent,
            "created_at_iso": self.created_at_iso,
            "targets": [t.to_dict() for t in self.targets],
        }

    @staticmethod
    def from_dict(d: dict) -> "UpgradeJob":
        return UpgradeJob(
            job_id=d["job_id"],
            pkg_path=d["pkg_path"],
            window_start=d["window_start"],
            window_end=d["window_end"],
            jitter_minutes=int(d.get("jitter_minutes", 0)),
            max_concurrent=int(d.get("max_concurrent", 1)),
            created_at_iso=d.get("created_at_iso", ""),
            targets=[UpgradeTarget.from_dict(t) for t in d.get("targets", [])],
        )


@dataclass
class UpgradeSchedule:
    """Wrapper around `{ "jobs": [...] }` for the on-disk JSON file."""

    jobs: list[UpgradeJob] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"jobs": [j.to_dict() for j in self.jobs]}

    @staticmethod
    def from_dict(d: dict) -> "UpgradeSchedule":
        return UpgradeSchedule(
            jobs=[UpgradeJob.from_dict(j) for j in d.get("jobs", [])],
        )


# ---------------------------------------------------------------------
# Window math
# ---------------------------------------------------------------------


def _parse_hhmm(s: str) -> dtime:
    """Parse "HH:MM" into a `datetime.time`. Raises ValueError on bad
    input.
    """
    parts = s.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"window must be HH:MM, got {s!r}")
    hh = int(parts[0])
    mm = int(parts[1])
    if not (0 <= hh <= 23) or not (0 <= mm <= 59):
        raise ValueError(f"window out of range: {s!r}")
    return dtime(hour=hh, minute=mm)


def _window_seconds(start: str, end: str) -> tuple[int, int]:
    """Return `(start_seconds, end_seconds)` from midnight. Handles
    wrap-around midnight (e.g. `22:00-04:00`) by adding 24 h to end.
    """
    s = _parse_hhmm(start)
    e = _parse_hhmm(end)
    s_sec = s.hour * 3600 + s.minute * 60
    e_sec = e.hour * 3600 + e.minute * 60
    if e_sec <= s_sec:
        e_sec += 24 * 3600
    return s_sec, e_sec


def compute_fire_time(
    window_start: str,
    window_end: str,
    *,
    jitter_minutes: int = 0,
    now: Optional[datetime] = None,
    rng: Optional[random.Random] = None,
) -> datetime:
    """Return a uniform-random firing time inside the window (with
    jitter added on top, both bounded to the window). Pure function —
    no I/O; `now` and `rng` are injectable for deterministic tests.
    """
    if now is None:
        now = datetime.now()
    if rng is None:
        rng = random.Random()
    s_sec, e_sec = _window_seconds(window_start, window_end)
    # Pick a base offset uniformly in [s_sec, e_sec).
    base = rng.randint(s_sec, max(s_sec, e_sec - 1))
    # Apply jitter and re-clamp to window bounds.
    if jitter_minutes:
        j = rng.randint(-jitter_minutes * 60, jitter_minutes * 60)
        base = max(s_sec, min(e_sec - 1, base + j))
    # The window is "today" relative to `now`. If the resulting
    # absolute time is in the past, push to tomorrow so the scheduler
    # doesn't fire immediately on a schedule that "already happened".
    day = now.replace(hour=0, minute=0, second=0, microsecond=0)
    fire_dt = day + timedelta(seconds=base)
    if fire_dt < now:
        fire_dt = fire_dt + timedelta(days=1)
    return fire_dt


# ---------------------------------------------------------------------
# Due-detection — picks at most `max_concurrent - in_progress` pending
# targets whose `fire_time_iso <= now`.
# ---------------------------------------------------------------------


def pick_due_targets(
    job: UpgradeJob,
    *,
    now: Optional[datetime] = None,
) -> list[UpgradeTarget]:
    """Return the pending targets that are due to fire, capped at
    `job.max_concurrent - in_progress_count`. Does not mutate the
    job; the caller is responsible for updating state when each
    pick is dispatched.
    """
    if now is None:
        now = datetime.now()
    in_progress = sum(
        1 for t in job.targets if t.state == UpgradeState.IN_PROGRESS
    )
    capacity = max(0, job.max_concurrent - in_progress)
    if capacity == 0:
        return []
    due: list[UpgradeTarget] = []
    for t in job.targets:
        if t.state != UpgradeState.PENDING:
            continue
        if not t.fire_time_iso:
            continue
        try:
            fire = datetime.fromisoformat(t.fire_time_iso)
        except ValueError:
            continue
        if fire <= now:
            due.append(t)
            if len(due) >= capacity:
                break
    return due


# ---------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------


class ScheduleStore:
    """JSON-on-disk persistence wrapper around [`UpgradeSchedule`].

    Reads and writes `~/.dcent/upgrade-schedule.json` (or a caller-
    supplied path). All methods are sync; the CLI wraps them in
    `asyncio.to_thread` where needed.
    """

    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path is not None else DEFAULT_SCHEDULE_PATH

    def load(self) -> UpgradeSchedule:
        if not self.path.exists():
            return UpgradeSchedule()
        try:
            with self.path.open("r", encoding="utf-8") as f:
                return UpgradeSchedule.from_dict(json.load(f))
        except (json.JSONDecodeError, OSError):
            return UpgradeSchedule()

    def save(self, schedule: UpgradeSchedule) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(schedule.to_dict(), f, indent=2)
        tmp.replace(self.path)

    # ----- High-level mutation helpers -------------------------------

    def add_job(
        self,
        pkg_path: str,
        targets: Iterable[str],
        window_start: str,
        window_end: str,
        *,
        jitter_minutes: int = 0,
        max_concurrent: int = 1,
        rng: Optional[random.Random] = None,
        now: Optional[datetime] = None,
    ) -> UpgradeJob:
        # Validate window early so we error before persisting.
        _parse_hhmm(window_start)
        _parse_hhmm(window_end)
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        if jitter_minutes < 0:
            raise ValueError("jitter_minutes must be >= 0")

        schedule = self.load()
        targets = list(targets)
        if not targets:
            raise ValueError("at least one target required")

        job_targets: list[UpgradeTarget] = []
        for ip in targets:
            fire = compute_fire_time(
                window_start, window_end,
                jitter_minutes=jitter_minutes,
                now=now, rng=rng,
            )
            job_targets.append(UpgradeTarget(
                ip=ip,
                state=UpgradeState.PENDING,
                fire_time_iso=fire.isoformat(timespec="seconds"),
            ))

        job = UpgradeJob(
            job_id=str(uuid.uuid4()),
            pkg_path=pkg_path,
            window_start=window_start,
            window_end=window_end,
            jitter_minutes=jitter_minutes,
            max_concurrent=max_concurrent,
            created_at_iso=(now or datetime.now()).isoformat(timespec="seconds"),
            targets=job_targets,
        )
        schedule.jobs.append(job)
        self.save(schedule)
        return job

    def cancel_job(self, job_id: str) -> bool:
        schedule = self.load()
        for job in schedule.jobs:
            if job.job_id == job_id:
                # Mark pending targets failed, leave done/in_progress
                # alone (the operator is opting out of any further
                # fire; in-flight installs stay in their state until
                # the executor reports back).
                for t in job.targets:
                    if t.state == UpgradeState.PENDING:
                        t.state = UpgradeState.FAILED
                        t.error = "cancelled by operator"
                self.save(schedule)
                return True
        return False

    def cancel_target(self, ip: str) -> int:
        """Cancel any pending entries for `ip` across all jobs.
        Returns the number of pending entries cancelled.
        """
        schedule = self.load()
        cancelled = 0
        for job in schedule.jobs:
            for t in job.targets:
                if t.ip == ip and t.state == UpgradeState.PENDING:
                    t.state = UpgradeState.FAILED
                    t.error = "cancelled by operator"
                    cancelled += 1
        if cancelled:
            self.save(schedule)
        return cancelled

    def update_target(
        self,
        job_id: str,
        ip: str,
        *,
        state: UpgradeState,
        error: str = "",
        detail: str = "",
    ) -> bool:
        schedule = self.load()
        for job in schedule.jobs:
            if job.job_id != job_id:
                continue
            for t in job.targets:
                if t.ip != ip:
                    continue
                now_iso = datetime.now().isoformat(timespec="seconds")
                if state == UpgradeState.IN_PROGRESS and not t.started_at_iso:
                    t.started_at_iso = now_iso
                if state in (
                    UpgradeState.DONE,
                    UpgradeState.FAILED,
                    UpgradeState.ROLLED_BACK,
                ):
                    t.finished_at_iso = now_iso
                t.state = state
                if error:
                    t.error = error
                if detail:
                    t.detail = detail
                self.save(schedule)
                return True
        return False
