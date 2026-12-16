# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD-VALIDATE (2026-11-03) static contracts for the host SD builder scripts.

Two functional builder defects were found while building every desk-side SD
image with real inputs (both reproduced, then fixed, then re-built green as
a NON-ROOT operator):

* ``build_sd_s19pro.sh`` — the per-model config patch wrote
  ``awk ... > "$WORKDIR/rootfs_new/etc/dcentrald.toml.patched"`` where the
  redirect executes in the CALLING (non-root) shell. The unsquashfs tree is
  root-owned, so the chip-patched variants (s17plus / t17 / t17plus) could
  never be built by a non-root operator with passwordless sudo — only from
  an actual root shell (the historical run environment), which is why it
  survived. Fixed by piping through ``$SUDO tee``.
* ``build_am3_bb_sd_vnish_bootbin_image.sh`` — the FAT16 budget sanity check
  added ``$ROOTFS_CPIO`` to the payload byte count even though ROOTFS_CPIO
  is never written to the card (only the final ``update.image.gz`` copy
  is). Every current-shape DCENT payload ships the same ramdisk as BOTH
  ``uramdisk.image.gz`` and ``ramdisk.gz``, so the content was counted twice
  and the release payload was falsely refused ("exceeds VNish P1 FAT16
  budget") although it fits next to the VNish verbatim kernel.

These tests pin the fixed shapes so a refactor cannot silently reintroduce
either defect. They are static (parse + pattern) — the functional proof is
the real non-root build of all six AM2/BB variants recorded in the campaign
report.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

from dcent_toolbox.core.vnish_sd_builder import repo_root_from_here

S19PRO_BUILDER = "projects/dcentos/scripts/build_sd_s19pro.sh"
BB_VNISH_BUILDER = "projects/dcentos/scripts/build_am3_bb_sd_vnish_bootbin_image.sh"


def _script(relative: str) -> Path:
    path = repo_root_from_here() / relative
    if not path.is_file():
        pytest.skip(f"builder script not present in this checkout: {relative}")
    return path


def test_s19pro_builder_syntax_is_valid():
    subprocess.run(["bash", "-n", str(_script(S19PRO_BUILDER))], check=True)


def test_bb_vnish_builder_syntax_is_valid():
    subprocess.run(["bash", "-n", str(_script(BB_VNISH_BUILDER))], check=True)


def test_s19pro_chip_patch_is_written_by_the_privileged_writer():
    """The .patched file must be created under $SUDO, not a caller redirect."""
    text = _script(S19PRO_BUILDER).read_text(encoding="utf-8")
    # The privileged pipe must exist ...
    assert re.search(
        r"\$SUDO awk[^|]*\|\s*\$SUDO tee \"\$WORKDIR/rootfs_new/etc/dcentrald\.toml\.patched\"",
        text,
        re.DOTALL,
    ), "chip-patch must pipe through $SUDO tee into the root-owned tree"
    # ... and the historical caller-side redirect must not return.
    assert (
        'dcentrald.toml.patched"'
        not in text.replace(
            '| $SUDO tee "$WORKDIR/rootfs_new/etc/dcentrald.toml.patched"', ""
        ).replace('dcentrald.toml.patched" >/dev/null', "")
        or '> "$WORKDIR/rootfs_new/etc/dcentrald.toml.patched"' not in text
    ), "a bare non-privileged redirect to dcentrald.toml.patched must not exist"


def test_bb_vnish_fat16_budget_counts_only_on_card_bytes():
    """ROOTFS_CPIO must never be added to the on-FAT payload budget."""
    text = _script(BB_VNISH_BUILDER).read_text(encoding="utf-8")
    budget_match = re.search(r"PAYLOAD_BYTES=0(.*?)FAT16_BUDGET_BYTES=", text, re.DOTALL)
    assert budget_match, "FAT16 budget block not found"
    budget_block = budget_match.group(1)
    assert "ROOTFS_CPIO" not in budget_block, (
        "the FAT16 budget must count only the bytes actually written to the "
        "card (boot.bin + uImage + dtb + the final update.image.gz copy); "
        "ROOTFS_CPIO is manifest-hashed, never FAT-written, and counting it "
        "double-counts the ramdisk on every current-shape payload"
    )
    # The on-FAT set itself must still be budgeted.
    assert 'for f in "$BOOTBIN_PATH" "$UIMAGE_SRC" "$DTB_SRC" "$RAMDISK_UIMAGE_TMP"' in (
        budget_block
    )


def test_bb_vnish_builder_still_refuses_oversized_on_card_payloads():
    """The budget gate itself must remain (only the double count was wrong)."""
    text = _script(BB_VNISH_BUILDER).read_text(encoding="utf-8")
    assert "exceeds VNish P1 FAT16 budget" in text
    assert "FAT16_USABLE_BYTES=$((FAT16_BUDGET_BYTES - 1048576))" in text
