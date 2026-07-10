# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent_toolbox.core.stratum — Stratum V1 proxy / tap / verify / vbits engine.

This package folds the previously-standalone ``tools/stratum_proxy.py``
(1271 LOC) and ``tools/verify_share.py`` (161 LOC) into a reusable engine
under the toolbox package, exposed by ``dcent stratum``. The standalone
``tools/`` scripts still work as before (their ``if __name__ ==
"__main__":`` paths are preserved).

Submodules:

* :mod:`proxy` — port-forward MITM. Re-exports the ``StratumProxy`` /
  ``StratumDecoder`` / ``ProxyStats`` / ``ProxyLogger`` classes from
  ``tools/stratum_proxy.py`` so we have a single canonical implementation.
* :mod:`verify_share` — offline share verifier (ckpool flip_80 +
  SHA-256d + target compare). Pure re-export from ``tools/verify_share.py``.
* :mod:`tap` — passive parser for captured Stratum traffic. Reads a
  proxy log (the textual format emitted by ``stratum_proxy.py``) or a
  plain JSON-RPC line stream and yields parsed messages.
* :mod:`vbits_histogram` — extracts the BIP320 version-rolling delta
  field from captured ``mining.submit`` messages, emits an ASCII bar
  chart + JSON + CSV. Closes R10-4 (lab unit BIP320 vbits histogram).

The engine modules are deliberately CLI-free — `dcent stratum` /
`stratum_proxy.py` / `verify_share.py` are the entrypoints.
"""

from __future__ import annotations

# ``BIP320_MASK`` is dependency-free — safe to import eagerly. The
# standalone-backed proxy symbols (StratumDecoder / StratumProxy /
# ProxyLogger / ProxyStats / parse_pool_url) are resolved lazily via
# the package ``__getattr__`` at the bottom of this module, so this
# package — and therefore the entire ``dcent`` CLI — imports fine in a
# pruned pip distribution that has no ``tools/stratum_proxy.py``.
# Accessing a proxy symbol is what raises the clear ImportError
# (graceful degradation: only ``dcent stratum proxy`` is affected).
from dcent_toolbox.core.stratum.proxy import BIP320_MASK
from dcent_toolbox.core.stratum.tap import (
    StratumTapMessage,
    iter_log_messages,
    parse_log_file,
)
from dcent_toolbox.core.stratum.vbits_histogram import (
    VbitsHistogram,
    build_histogram,
    format_ascii_histogram,
    histogram_to_csv,
    histogram_to_json,
)
from dcent_toolbox.core.stratum.verify_share import (
    compute_merkle_root,
    difficulty_to_target,
    flip_80,
    sha256d,
    verify_share,
)

__all__ = [
    "BIP320_MASK",
    "StratumDecoder",
    "StratumProxy",
    "ProxyLogger",
    "ProxyStats",
    "parse_pool_url",
    "StratumTapMessage",
    "iter_log_messages",
    "parse_log_file",
    "VbitsHistogram",
    "build_histogram",
    "format_ascii_histogram",
    "histogram_to_csv",
    "histogram_to_json",
    "compute_merkle_root",
    "difficulty_to_target",
    "flip_80",
    "sha256d",
    "verify_share",
]

# Standalone-backed proxy symbols, forwarded lazily so this package
# imports without ``tools/stratum_proxy.py`` (pruned pip dist). They
# stay in ``__all__`` for introspection / ``import *`` semantics; the
# clear ImportError surfaces only on actual attribute access.
_PROXY_LAZY = frozenset(
    {"StratumDecoder", "StratumProxy", "ProxyLogger", "ProxyStats", "parse_pool_url"}
)


def __getattr__(name: str):  # PEP 562
    if name in _PROXY_LAZY:
        from dcent_toolbox.core.stratum import proxy as _proxy

        return getattr(_proxy, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
