# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Async batch orchestrator — run operations across multiple miners."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.utils.logging import log


@dataclass
class BatchResult:
    """Result of a batch operation on a single miner."""
    miner: Miner
    success: bool
    message: str = ""
    data: Any = None
    error: str = ""


# Type alias for batch operation functions
BatchOperation = Callable[[Miner], Awaitable[BatchResult]]


async def run_batch(
    miners: list[Miner],
    operation: BatchOperation,
    concurrency: int = 10,
    show_progress: bool = True,
    label: str = "Processing",
) -> list[BatchResult]:
    """Run an async operation on multiple miners with concurrency control.

    Args:
        miners: List of miners to operate on
        operation: Async function taking Miner, returning BatchResult
        concurrency: Max parallel operations
        show_progress: Show rich progress bar
        label: Progress bar label

    Returns:
        List of BatchResult (one per miner, same order as input)
    """
    if not miners:
        return []
    if concurrency < 1:
        raise ValueError("concurrency must be >= 1")

    semaphore = asyncio.Semaphore(concurrency)
    results: list[BatchResult] = [None] * len(miners)  # type: ignore

    async def run_one(index: int, miner: Miner, progress: Progress | None, task_id: Any) -> None:
        async with semaphore:
            try:
                result = await operation(miner)
                results[index] = result
            except Exception as e:
                results[index] = BatchResult(
                    miner=miner, success=False, error=str(e)
                )
            finally:
                if progress and task_id is not None:
                    progress.advance(task_id)

    if show_progress and len(miners) > 1:
        with Progress(
            SpinnerColumn(),
            TextColumn("[bold blue]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TextColumn("[cyan]{task.completed}/{task.total}"),
        ) as progress:
            task_id = progress.add_task(label, total=len(miners))
            tasks = [
                run_one(i, miner, progress, task_id)
                for i, miner in enumerate(miners)
            ]
            await asyncio.gather(*tasks)
    else:
        tasks = [
            run_one(i, miner, None, None)
            for i, miner in enumerate(miners)
        ]
        await asyncio.gather(*tasks)

    return results


def summarize_results(results: list[BatchResult]) -> tuple[int, int]:
    """Return (success_count, failure_count) from batch results."""
    success = sum(1 for r in results if r.success)
    return success, len(results) - success
