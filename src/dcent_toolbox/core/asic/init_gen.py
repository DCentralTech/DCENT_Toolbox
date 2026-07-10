# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Init-sequence generator engine — wraps `tools/init_sequence_generator.py`.

Re-exports the standalone tool's pure-Python building blocks under a
stable package path so the CLI command and tests can reuse them without
shelling out.

The standalone tool is preserved at `tools/init_sequence_generator.py`
and remains executable on its own; this module imports it via the
repo-relative path so there is exactly one source of truth for the
codec / PLL math.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "CHIP_CONFIGS",
    "CHIP_FAMILIES",
    "generate",
    "format_output",
    "calculate_pll_params",
    "pll_params_to_register",
    "InitGenResult",
]


# Stable chip-family enum mirrored from the standalone tool's
# ``CHIP_CONFIGS`` keys. Kept as a static copy (same philosophy as
# ``fpga_regs.AXI_BASE``) so callers — notably the ``dcent asic``
# argparse ``choices=`` evaluated for *every* ``dcent`` invocation —
# can read the valid chip list WITHOUT forcing the standalone tool to
# load. A pruned pip distribution has no ``tools/`` dir; this keeps the
# whole CLI importable. Drift against the real ``CHIP_CONFIGS.keys()``
# is regression-pinned by ``tests/test_asic_standalone_static_mirror.py``
# (which runs from a source checkout where the tool IS present).
CHIP_FAMILIES: tuple[str, ...] = (
    "bm1366",
    "bm1368",
    "bm1370",
    "bm1397",
    "bm1362",
)


_TOOL_MODULE: Any | None = None


def _locate_tools_init_generator() -> Path:
    """Locate the bundled ``init_sequence_generator.py`` helper.

    Resolves the copy vendored inside the package (``dcent_toolbox/_tools/``) so a
    pip-installed wheel / standalone checkout is self-contained; falls back to a
    repo-root ``tools/`` dir in a development monorepo.
    """
    from dcent_toolbox._tools import resolve

    path = resolve("init_sequence_generator.py")
    if path is None:
        raise FileNotFoundError(
            "Could not locate the bundled init_sequence_generator.py helper "
            "(expected in dcent_toolbox/_tools/)."
        )
    return path


def _load_tool_module() -> Any:
    """Import the standalone tool as a module, cached."""
    global _TOOL_MODULE
    if _TOOL_MODULE is not None:
        return _TOOL_MODULE
    path = _locate_tools_init_generator()
    spec = importlib.util.spec_from_file_location(
        "_dcent_init_sequence_generator", str(path)
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create spec for {path}")
    module = importlib.util.module_from_spec(spec)
    # Register so re-imports return the same module object
    sys.modules.setdefault("_dcent_init_sequence_generator", module)
    spec.loader.exec_module(module)
    _TOOL_MODULE = module
    return module


# --- Public re-exports as module-level attributes ----------------------------


def __getattr__(name: str) -> Any:  # PEP 562 lazy attribute hook
    if name in {
        "CHIP_CONFIGS",
        "calculate_pll_params",
        "pll_params_to_register",
        "generate_init_sequence",
        "format_raw_hex",
        "format_annotated",
        "format_python",
    }:
        return getattr(_load_tool_module(), name)
    raise AttributeError(name)


@dataclass
class InitGenResult:
    """Result of an init-sequence generation pass."""

    chip: str
    num_chips: int
    target_freq_mhz: float
    target_voltage: float
    target_baud: int
    formatted: str
    output_format: str
    pll_info: dict[str, Any] | None = None


def generate(
    *,
    chip: str = "bm1366",
    num_chips: int | None = None,
    freq_mhz: float | None = None,
    voltage: float | None = None,
    baud: int = 115200,
    ticket_mask: int = 0,
    enable_version_rolling: bool = True,
    output: str = "hex",
) -> InitGenResult:
    """Generate an ASIC init sequence for the given chip/chain.

    Mirrors the standalone tool's `main()` flow but returns a structured
    result instead of writing to stdout. Validation matches the tool
    (1 <= num_chips <= 127).
    """
    if output not in {"hex", "annotated", "python"}:
        raise ValueError(f"unknown output format: {output!r}")

    tool = _load_tool_module()
    cfg = tool.CHIP_CONFIGS.get(chip)
    if cfg is None:
        raise ValueError(f"unknown chip type: {chip!r}")

    nchips = num_chips if num_chips is not None else cfg["default_chips"]
    if nchips < 1 or nchips > 127:
        raise ValueError(f"num_chips must be 1..127 (got {nchips})")
    freq = freq_mhz if freq_mhz is not None else cfg["default_freq_mhz"]
    volt = voltage if voltage is not None else cfg["default_voltage"]

    sequence = tool.generate_init_sequence(
        chip_type=chip,
        num_chips=nchips,
        target_freq_mhz=freq,
        target_voltage=volt,
        target_baud=baud,
        ticket_mask=ticket_mask,
        enable_version_rolling=enable_version_rolling,
    )

    formatted = format_output(sequence, chip, nchips, freq, volt, output)

    pll_info = None
    try:
        pll_info = dict(tool.calculate_pll_params(freq, chip))
    except Exception:
        pll_info = None

    return InitGenResult(
        chip=chip,
        num_chips=nchips,
        target_freq_mhz=float(freq),
        target_voltage=float(volt),
        target_baud=int(baud),
        formatted=formatted,
        output_format=output,
        pll_info=pll_info,
    )


def format_output(
    sequence: list,
    chip: str,
    num_chips: int,
    freq_mhz: float,
    voltage: float,
    output: str,
) -> str:
    """Format a generated sequence using the standalone tool's formatters."""
    tool = _load_tool_module()
    if output == "hex":
        return tool.format_raw_hex(sequence)
    if output == "annotated":
        return tool.format_annotated(sequence, chip, num_chips, freq_mhz, voltage)
    if output == "python":
        return tool.format_python(sequence, chip, num_chips)
    raise ValueError(f"unknown output format: {output!r}")
