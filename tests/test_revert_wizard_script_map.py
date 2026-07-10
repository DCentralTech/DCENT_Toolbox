"""BUG-P1 regression (2026-06-10 Universal Deployment mission): every script
named in the revert-to-stock wizard's family->script map MUST exist on disk.

Before the fix, `am1-s9` and the two `am3-bb` entries named
`revert_to_stock_am1_s9.sh` / `revert_to_stock_am3_bb_s19jpro.sh` — neither of
which exists — so the S9 and BeagleBone revert wizard failed at exec. This test
pins the whole map against the real `dcentos/scripts/` tree so the same
drift cannot recur silently.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from dcent_toolbox.tui.widgets.revert_to_stock_wizard import _REVERT_SCRIPTS

# tests/ -> dcent-toolbox/ -> projects/ -> <repo root>
REPO_ROOT = Path(__file__).resolve().parents[3]
# In the development monorepo the DCENT_OS firmware tree (which owns the
# revert_to_stock_*.sh scripts) sits beside the toolbox. The map values are now
# DCENT_OS-relative (e.g. "scripts/revert_to_stock_s9.sh"), so resolve them
# against that source root.
DCENT_OS_ROOT = REPO_ROOT / "projects" / "dcentos"
SCRIPTS_DIR = DCENT_OS_ROOT / "scripts"


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_every_mapped_revert_script_exists():
    missing = []
    for family, rel in _REVERT_SCRIPTS.items():
        if not (DCENT_OS_ROOT / rel).is_file():
            missing.append((family, rel))
    assert not missing, (
        "revert-to-stock wizard maps non-existent scripts (BUG-P1 class): "
        f"{missing}"
    )


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_s9_and_bb_revert_scripts_resolve():
    # The two families that were broken — assert their fixed targets exist.
    assert (DCENT_OS_ROOT / _REVERT_SCRIPTS["am1-s9"]).is_file()
    assert (DCENT_OS_ROOT / _REVERT_SCRIPTS["am3-bb-s19jpro"]).is_file()
    assert (DCENT_OS_ROOT / _REVERT_SCRIPTS["am3-bb"]).is_file()
