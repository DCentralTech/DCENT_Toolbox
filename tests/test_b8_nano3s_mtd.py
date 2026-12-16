# SPDX-License-Identifier: GPL-3.0-only
"""Exercise SDK MTD and stub-parser mm_ota tests with readback patch 0001 alone."""
from pathlib import Path
import subprocess

from .test_b8_sdk_upstream import MINER, ROOT, compile_case


def test_0001_readback_and_updater(tmp_path):
    overlay = ROOT / "projects/dcentos-avalon/meta-dcent-nano3s/recipes-apps/avalon-miner/files"
    patch = next(overlay.glob("0001-*.patch"))
    files = [line[6:] for line in patch.read_text().splitlines() if line.startswith("+++ b/")]
    for name in files:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((MINER / name).read_bytes())
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i", patch], cwd=tmp_path, check=True)
    includes = ("hal/platform/linux osif app miner_mgmt/ota common/proto common/log common/util "
                "common/ini miner_core/stratum common/pool common/cfgwr miner_mgmt/net hal/board "
                "tests/fixtures miner_mgmt/tests hal/tests")
    for name, sources in (("mtd_dev", ["hal/tests/test_mtd_dev.c", "hal/platform/linux/mtd_dev.c"]),
                          ("mm_ota", ["miner_mgmt/tests/test_mm_ota.c"])):
        # Include relative sources against the same staged tree. Original headers live in the pinned SDK.
        staged_includes = " ".join(str(tmp_path / inc) for inc in includes.split())
        compile_case(tmp_path, name, [str(tmp_path / src) if src in files else src for src in sources],
                     staged_includes + " " + includes)
