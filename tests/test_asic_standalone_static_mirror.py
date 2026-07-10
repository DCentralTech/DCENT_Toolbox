"""Production-readiness pin: the `core.asic` static mirrors must not
drift from the standalone `tools/` source of truth.

Background — a pip-installed (pruned) distribution has no repo-root
`tools/` dir. `cli/commands/asic.py::register()` runs for *every*
`dcent` invocation and used to touch `init_gen.CHIP_CONFIGS` /
`pic_analyze.list_models()`, both of which lazily load a standalone
`tools/*.py` script. With no `tools/` that raised at registration time
and `dcent` was dead in any pip install (clean-venv build smoke caught
it).

The fix mirrors the stable enums (`init_gen.CHIP_FAMILIES`,
`pic_analyze.KNOWN_MODELS`) as static copies — the same philosophy as
`fpga_regs.AXI_BASE`. These tests guarantee the static mirrors stay
byte-equal to the real standalone-tool catalogues. They run from a
source checkout / CI where `tools/` IS present, so they validate the
single-source-of-truth contract; if the standalone tool is genuinely
absent the drift cannot be checked and the test skips (the mirror is
all a pruned dist has anyway).
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.asic import init_gen, pic_analyze


def test_chip_families_mirror_matches_standalone_chip_configs():
    """init_gen.CHIP_FAMILIES == the real tool's CHIP_CONFIGS keys."""
    try:
        real_keys = tuple(init_gen.CHIP_CONFIGS.keys())  # lazy → tool
    except (FileNotFoundError, ImportError):
        pytest.skip("standalone tools/init_sequence_generator.py absent")
    assert init_gen.CHIP_FAMILIES == real_keys, (
        "init_gen.CHIP_FAMILIES drifted from "
        "tools/init_sequence_generator.py::CHIP_CONFIGS — update the "
        f"static mirror. static={init_gen.CHIP_FAMILIES!r} "
        f"real={real_keys!r}"
    )


def test_known_models_mirror_matches_standalone_i2c_maps():
    """pic_analyze.KNOWN_MODELS == the real tool's I2C_MAPS keys."""
    try:
        tool = pic_analyze._load_tool()  # noqa: SLF001 — drift probe
    except (FileNotFoundError, ImportError):
        pytest.skip("standalone tools/pic_protocol_analyzer.py absent")
    real = set(tool.I2C_MAPS.keys())
    assert set(pic_analyze.KNOWN_MODELS) == real, (
        "pic_analyze.KNOWN_MODELS drifted from "
        "tools/pic_protocol_analyzer.py::I2C_MAPS — update the static "
        f"mirror. static={sorted(pic_analyze.KNOWN_MODELS)} "
        f"real={sorted(real)}"
    )


def test_static_mirrors_are_importable_without_touching_tools():
    """The mirrors themselves are plain constants — reading them must
    not raise even if the standalone tool is gone (the whole point)."""
    assert isinstance(init_gen.CHIP_FAMILIES, tuple)
    assert init_gen.CHIP_FAMILIES, "must be non-empty"
    assert isinstance(pic_analyze.KNOWN_MODELS, tuple)
    assert pic_analyze.KNOWN_MODELS, "must be non-empty"
