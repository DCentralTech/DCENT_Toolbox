# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Stratum V1 transparent proxy engine.

Re-exports the canonical implementation from ``tools/stratum_proxy.py``
(1271 LOC) so we have ONE source of truth. The standalone script keeps
its ``if __name__ == "__main__":`` entrypoint and continues to work as
before; this module just imports its classes for in-process use by
``dcent stratum proxy``.

If the standalone module isn't importable (tools/ pruned from a
distribution package), this module raises a clear ImportError on
attribute access — the engine is best-effort and degrades gracefully.

BIP320 version-rolling mask (positions 13..28, ``0x1FFFE000``) is also
exported here as a single canonical constant — every Stratum-touching
piece of the toolbox references it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

# BIP320 version-rolling mask. Re-used by tap + vbits_histogram +
# any downstream tooling. Sourced from the AM2 BIP320 reconstruction
# rule (mask 0x1FFFE000, positions 13..28).
BIP320_MASK: int = 0x1FFFE000


def _load_standalone_proxy() -> Any:
    """Import the bundled ``stratum_proxy.py`` helper as a module without
    polluting sys.modules under a confusing name.

    Resolves the copy vendored inside the package (``dcent_toolbox/_tools/``) so a
    pip-installed wheel / standalone checkout is self-contained; falls back to a
    repo-root ``tools/`` dir in a development monorepo.
    """
    from dcent_toolbox._tools import resolve

    target = resolve("stratum_proxy.py")
    if target is None:
        raise ImportError(
            "Cannot locate the bundled stratum_proxy.py helper (expected in "
            "dcent_toolbox/_tools/). The dcent_toolbox.core.stratum.proxy "
            "engine requires it."
        )
    mod_name = "_dcent_stratum_proxy_standalone"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load spec for {target}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module

# Lazy re-export (PEP 562). The ``stratum_proxy.py`` helper is vendored inside
# the package (``dcent_toolbox/_tools/``), so it ships with a pip install. We
# still degrade gracefully by contract: the package imports fine even if the
# helper is somehow absent, and *accessing* a proxy symbol is what raises the
# clear ImportError — so the whole ``dcent`` CLI stays importable regardless.
# ``BIP320_MASK`` (above) is dependency-free and stays eager — every
# Stratum-touching piece of the toolbox imports it directly.
_LAZY_EXPORTS = frozenset(
    {
        "StratumDecoder",
        "StratumProxy",
        "ProxyLogger",
        "ProxyStats",
        "parse_pool_url",
        "DIRECTION_MINER",
        "DIRECTION_POOL",
    }
)


def __getattr__(name: str) -> Any:  # PEP 562 — lazy, per the contract
    if name in _LAZY_EXPORTS:
        # _load_standalone_proxy() caches via sys.modules, so repeated
        # attribute access is cheap after the first resolve.
        return getattr(_load_standalone_proxy(), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | _LAZY_EXPORTS)


__all__ = [
    "BIP320_MASK",
    "StratumDecoder",
    "StratumProxy",
    "ProxyLogger",
    "ProxyStats",
    "parse_pool_url",
    "DIRECTION_MINER",
    "DIRECTION_POOL",
]
