# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-side fleet daemon for ``dcent serve``.

This package is the W10 "One Tool To Rule Them All" fleet-service gap
closer: an always-on, headless host-side daemon that discovers + polls
the operator's fleet, exposes a Prometheus ``/metrics`` endpoint and a
``/status`` JSON endpoint (bound to ``127.0.0.1`` by default), and runs
the existing rules engine on every poll tick so alerts fire without the
operator hand-running ``dcent rules run-once``.

It is SEPARATE from the on-miner ``dcentrald`` ``/metrics`` exporter —
this runs on the operator's workstation / a small always-on host and
aggregates the whole fleet.

Public surface:

* :class:`~dcent_toolbox.core.serve.daemon.ServeDaemon` — the daemon.
* :class:`~dcent_toolbox.core.serve.daemon.ServeConfig` — its config.
* :class:`~dcent_toolbox.core.serve.metrics.MinerSnapshot` — one miner's
  telemetry at scrape time.
* :func:`~dcent_toolbox.core.serve.metrics.render_metrics` — the
  hand-rolled Prometheus text-exposition writer (no extra deps).

Nothing here imports a heavy optional dependency at module load — the
hand-rolled exporter uses only the stdlib, and the backend / rules
stacks are resolved lazily so a clean wheel imports the whole CLI with
no ``[serve]`` extra installed.
"""

from __future__ import annotations

from dcent_toolbox.core.serve.daemon import (
    DEFAULT_BIND,
    DEFAULT_POLL_INTERVAL_S,
    DEFAULT_PORT,
    DEFAULT_SCAN,
    ServeConfig,
    ServeDaemon,
)
from dcent_toolbox.core.serve.metrics import (
    CONTENT_TYPE_LATEST,
    MinerSnapshot,
    render_metrics,
)

__all__ = [
    "CONTENT_TYPE_LATEST",
    "DEFAULT_BIND",
    "DEFAULT_POLL_INTERVAL_S",
    "DEFAULT_PORT",
    "DEFAULT_SCAN",
    "MinerSnapshot",
    "ServeConfig",
    "ServeDaemon",
    "render_metrics",
]
