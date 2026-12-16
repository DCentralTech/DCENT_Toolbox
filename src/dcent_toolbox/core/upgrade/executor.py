# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-target executor — REUSES `core/installer.py`.

The executor is intentionally thin. For each due target it:

  1. Loads the package via `core.install_package.InstallPackage.load`.
  2. Builds a plan via `core.installer.create_install_plan`.
  3. Drives the flash via `core.installer.execute_install`.
  4. Updates the schedule store with the resulting state.

It NEVER reimplements a flash path, NEVER bypasses install safety
gates (G5/G6/G7, restore-verified, dsPIC fw=0x86, EEPROM denylist,
accept-*-lab flags). If the installer refuses, the executor records
`failed` and moves on — operator must rerun with the appropriate
safety flag to override.

D-Central Technologies, 2026
"""

from __future__ import annotations

import asyncio
from typing import Awaitable, Callable, Optional

from dcent_toolbox.core.installer import (
    InstallPlan,
    InstallResult,
    create_install_plan,
    execute_install,
)
from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.upgrade.scheduler import (
    ScheduleStore,
    UpgradeJob,
    UpgradeState,
    UpgradeTarget,
    pick_due_targets,
)


# Type alias — caller can inject a fake `(miner, plan, package)` runner
# for tests. Signature mirrors `execute_install`.
ExecuteInstallFn = Callable[
    [Miner, InstallPlan, Optional[InstallPackage], str],
    Awaitable[InstallResult],
]


async def run_upgrade_target(
    target: UpgradeTarget,
    job: UpgradeJob,
    *,
    store: ScheduleStore,
    package: Optional[InstallPackage] = None,
    password: str = "",
    execute_install_fn: Optional[ExecuteInstallFn] = None,
    create_plan_fn: Optional[Callable[..., Awaitable[InstallPlan]]] = None,
) -> UpgradeState:
    """Run a single per-target upgrade. Drives the schedule store
    through `in_progress → done | failed | rolled_back`.

    `execute_install_fn` and `create_plan_fn` are injectable for
    tests; defaults call the real installer.
    """
    miner = Miner(ip=target.ip)
    execute_install_fn = execute_install_fn or _default_execute

    store.update_target(
        job.job_id, target.ip,
        state=UpgradeState.IN_PROGRESS,
        detail="executor: starting create_install_plan",
    )

    try:
        if create_plan_fn is None:
            from dcent_toolbox.cli.commands.install import _artifact_ioc_preflight
            from dcent_toolbox.core.detector import detect_firmware

            if package is None:
                raise ValueError("Scheduled upgrade requires a local package.")
            blockers, warnings = _artifact_ioc_preflight(
                package.source_path or job.pkg_path, package, False,
            )
            if blockers:
                raise ValueError("; ".join(blockers))
            if warnings:
                store.update_target(job.job_id, target.ip, state=UpgradeState.IN_PROGRESS,
                                    detail="; ".join(warnings))
            miner = await detect_firmware(miner, password=password)
            create_plan_fn = create_install_plan
        plan = await create_plan_fn(
            miner,
            package,
            password=password,
        )
    except Exception as e:
        store.update_target(
            job.job_id, target.ip,
            state=UpgradeState.FAILED,
            error=f"create_install_plan: {e}",
        )
        return UpgradeState.FAILED

    if plan.is_blocked or plan.planner_outcome not in ("supported", "runtime-only"):
        store.update_target(
            job.job_id, target.ip,
            state=UpgradeState.FAILED,
            error=(
                f"planner refused: outcome={plan.planner_outcome}, "
                f"blockers={'; '.join(plan.blockers) if plan.blockers else 'none'}"
            ),
        )
        return UpgradeState.FAILED

    try:
        result = await execute_install_fn(miner, plan, package, password)
    except Exception as e:
        store.update_target(
            job.job_id, target.ip,
            state=UpgradeState.FAILED,
            error=f"execute_install raised: {e}",
        )
        return UpgradeState.FAILED

    if result.success:
        store.update_target(
            job.job_id, target.ip,
            state=UpgradeState.DONE,
            detail="install acknowledged by miner",
        )
        return UpgradeState.DONE
    else:
        store.update_target(
            job.job_id, target.ip,
            state=UpgradeState.FAILED,
            error=result.error or "execute_install returned success=False",
        )
        return UpgradeState.FAILED


async def _default_execute(
    miner: Miner,
    plan: InstallPlan,
    package: Optional[InstallPackage],
    password: str,
) -> InstallResult:
    return await execute_install(miner, plan, package, password=password)


async def run_due_targets(
    *,
    store: Optional[ScheduleStore] = None,
    password: str = "",
    execute_install_fn: Optional[ExecuteInstallFn] = None,
    create_plan_fn: Optional[Callable[..., Awaitable[InstallPlan]]] = None,
    package_loader: Optional[Callable[[str], InstallPackage]] = None,
) -> list[tuple[str, str, UpgradeState]]:
    """Idempotent run-due cycle: iterate over jobs in the store, pick
    due pending targets, run them. Returns a list of
    `(job_id, ip, final_state)` tuples for everything fired in this
    cycle.

    Idempotency: a target that is already in `IN_PROGRESS / DONE /
    FAILED / ROLLED_BACK` is never re-fired. Running `run_due_targets`
    twice in a row picks up zero extra targets the second time (unless
    new ones became due in between).
    """
    store = store or ScheduleStore()
    package_loader = package_loader or InstallPackage.load
    fired: list[tuple[str, str, UpgradeState]] = []

    schedule = store.load()
    for job in schedule.jobs:
        due = pick_due_targets(job)
        if not due:
            continue
        try:
            package = package_loader(job.pkg_path)
        except Exception as e:
            # Mark every due target as failed — we can't proceed
            # without the package.
            for t in due:
                store.update_target(
                    job.job_id, t.ip,
                    state=UpgradeState.FAILED,
                    error=f"package load failed: {e}",
                )
                fired.append((job.job_id, t.ip, UpgradeState.FAILED))
            continue
        # Honour max_concurrent by running due targets concurrently
        # but bounded.
        sem = asyncio.Semaphore(max(1, job.max_concurrent))

        async def _one(t: UpgradeTarget):
            async with sem:
                final = await run_upgrade_target(
                    t, job,
                    store=store,
                    package=package,
                    password=password,
                    execute_install_fn=execute_install_fn,
                    create_plan_fn=create_plan_fn,
                )
                return (job.job_id, t.ip, final)

        results = await asyncio.gather(*[_one(t) for t in due])
        fired.extend(results)
    return fired
