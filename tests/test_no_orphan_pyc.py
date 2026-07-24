"""Guard against a lost source module surviving only as a ``.pyc``.

The 2026-07-18 crash (commit ``1132a934``) lost
``core/cv1835_artifact_state.py`` and left only its ``__pycache__/*.pyc``.
Because that ``.pyc`` was the sole surviving copy of a real, imported module,
a single collection error silently zeroed the ENTIRE test suite for the
standard ``pytest`` command until the module was reconstructed.

This test makes that class of loss LOUD: every compiled ``.pyc`` under the
package must have a live sibling source ``.py``. An orphan ``.pyc`` (no ``.py``)
means a source module was lost — fail visibly instead of shipping stale bytecode
that shadows a missing source.
"""

from __future__ import annotations

from pathlib import Path

import dcent_toolbox

PACKAGE_ROOT = Path(dcent_toolbox.__file__).resolve().parent


def test_no_orphan_pyc_without_source_module() -> None:
    orphans: list[str] = []
    for pyc in PACKAGE_ROOT.rglob("__pycache__/*.pyc"):
        # __pycache__/<module>.<tag>.pyc  ->  ../<module>.py
        module_stem = pyc.name.split(".", 1)[0]
        source = pyc.parent.parent / f"{module_stem}.py"
        if not source.is_file():
            orphans.append(str(pyc.relative_to(PACKAGE_ROOT)))
    assert not orphans, (
        "Compiled .pyc files with no sibling source .py were found — a source "
        "module was lost and survives only as bytecode:\n  " + "\n  ".join(orphans)
    )
