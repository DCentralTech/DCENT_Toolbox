# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Live geometry guard for the retained six-partition Amlogic writer.

The mtd5 window belongs to the exact S19k stock-system layout recorded in
scripts/lib/am3_geometry.sh. Classic/A126/Plus120 use a different seven-row
layout: mtd5 is config and mtd6 is nvdata. A model name or a prior backup must
never substitute for checking the current kernel's map before erasure.
"""

import shlex
from collections.abc import Sequence

from dcent_toolbox.core.nand_layout import (
    AMLOGIC_RECOVERY_FLAG_OFFSET,
    AMLOGIC_ROOTFS_ERASE_BLOCKS,
    AMLOGIC_ROOTFS_OFFSET,
)


SIX_MTD_ROWS = (
    ('bootloader', 0x00200000),
    ('tpl', 0x00800000),
    ('stock_system', 0x03200000),
    ('stock_config', 0x00500000),
    ('overlay', 0x02000000),
    ('system', 0x09900000),
)
SEVEN_MTD_ROWS = (
    ('bootloader', 0x00200000),
    ('tpl', 0x00800000),
    ('misc', 0x00200000),
    ('recovery', 0x01000000),
    ('boot', 0x02000000),
    ('config', 0x00500000),
    ('nvdata', 0x0B900000),
)
ERASE_BYTES = 0x20000
NAND_PAGE_BYTES = (512, 1024, 2048, 4096, 8192, 16384)
_SIX_MTD_TABLE = tuple(
    f'mtd{index}: {size:08x} {ERASE_BYTES:08x} "{name}"'
    for index, (name, size) in enumerate(SIX_MTD_ROWS)
)
_SEVEN_MTD_TABLE = tuple(
    f'mtd{index}: {size:08x} {ERASE_BYTES:08x} "{name}"'
    for index, (name, size) in enumerate(SEVEN_MTD_ROWS)
)


def has_registered_amlogic_rootfs_map(lines: Sequence[str], count: int) -> bool:
    """Match the ordered 6-MTD table used by the write-time geometry guard."""
    return count == len(_SIX_MTD_TABLE) and tuple(" ".join(line.split()) for line in lines) == _SIX_MTD_TABLE


def has_registered_seven_mtd_stock_map(lines: Sequence[str], count: int) -> bool:
    """Match the ordered 7-MTD stock/VNish Amlogic table (mtd5=config, mtd6=nvdata)."""
    return count == len(_SEVEN_MTD_TABLE) and tuple(" ".join(line.split()) for line in lines) == _SEVEN_MTD_TABLE


def detect_amlogic_mtd_layout(lines: Sequence[str], count: int) -> str:
    """Classify a live Amlogic /proc/mtd capture as '6mtd', '7mtd', or 'unknown'."""
    if has_registered_amlogic_rootfs_map(lines, count):
        return "6mtd"
    if has_registered_seven_mtd_stock_map(lines, count):
        return "7mtd"
    return "unknown"


def clean_amlogic_window_function() -> str:
    """Define a shell check for the exact physical window's current eraseblock map."""
    start = AMLOGIC_ROOTFS_OFFSET // ERASE_BYTES
    stop = start + AMLOGIC_ROOTFS_ERASE_BLOCKS
    total = SIX_MTD_ROWS[5][1] // ERASE_BYTES
    # mtdinfo may print unlabeled rows where its per-block query was unsupported.
    # Require every row and match its BAD output to a stable kernel total. Known
    # bad or locked blocks outside the update window do not disqualify the window.
    awk = r'''
        /error!|could not|unavailable/ { exit 1 }
        /^Bad blocks are allowed:[ \t]+true$/ { allowed++; next }
        /^Eraseblock map:[ \t]*$/ { if (map++) exit 1; next }
        !map { next }
        {
            for (i = 1; i <= NF;) {
                if (i + 1 > NF || $i != sprintf("%d:", block) ||
                    $(i + 1) != sprintf("%08x", block * erase)) exit 1
                i += 2
                readonly = (i <= NF && $i == "RO")
                if (readonly) i++
                damaged = (i <= NF && $i == "BAD")
                if (damaged) { bad++; i++ }
                if (block >= first && block < stop && (readonly || damaged)) exit 1
                block++
            }
        }
        END { if (allowed != 1 || map != 1 || block != total || bad != reported) exit 1 }
    '''
    return (
        'dcent_clean_amlogic_window() ( '
        'before=$(cat /sys/class/mtd/mtd5/bad_blocks) || exit 1; '
        'case "$before" in ""|*[!0-9]*) exit 1;; esac; '
        'blocks=$(LC_ALL=C mtdinfo -M /dev/mtd5 2>&1) || exit 1; '
        'after=$(cat /sys/class/mtd/mtd5/bad_blocks) || exit 1; '
        '[ "$before" = "$after" ] || exit 1; '
        'printf "%s\\n" "$blocks" | '
        f'awk -v first={start} -v stop={stop} -v total={total} '
        f'-v erase={ERASE_BYTES} -v reported="$before" {shlex.quote(awk)}; '
        '); '
    )


def six_mtd_write_guard() -> str:
    """Return a read-only shell subshell that must succeed before a write.

All paths and expected values are fixed. There is no environment override or
caller-supplied geometry. Keep this in the same command as erase/write so the
destructive operation rechecks geometry even if an earlier plan was valid.
"""
    expected = '\n'.join(_SIX_MTD_TABLE)
    # Canonicalize only whitespace. Extra, reordered or malformed rows survive
    # the comparison and fail; reading /proc/mtd must itself succeed.
    checks = [
        'dcent_mtd_map=$(cat /proc/mtd) || exit 1',
        'dcent_mtd_rows=$(printf "%s\\n" "$dcent_mtd_map" | '
        'awk \'NR == 1 && $0 ~ /^dev:/ { next } '
        'NF { $1=$1; print }\') || exit 1',
        f'[ "$dcent_mtd_rows" = {shlex.quote(expected)} ] || exit 1',
        '[ -c /dev/mtd5 ] && [ ! -L /dev/mtd5 ] || exit 1',
    ]
    for index, (name, size) in enumerate(SIX_MTD_ROWS):
        prefix = f'/sys/class/mtd/mtd{index}/'
        for attribute, value in (('name', name), ('size', size), ('erasesize', 131072)):
            checks.append(
                f'[ "$(cat {prefix}{attribute})" = {shlex.quote(str(value))} ] || exit 1'
            )
    return '( ' + '; '.join(checks) + '; )'


def seven_mtd_write_guard() -> str:
    """Return a read-only shell subshell verifying the 7-MTD stock/VNish layout.

    Confirms mtd5='config' (5 MiB) and mtd6='nvdata' (185 MiB) so a 7-MTD
    stock/VNish conversion route can never be confused with the 6-MTD
    mtd5='system' rootfs-window layout.
    """
    expected = '\n'.join(_SEVEN_MTD_TABLE)
    checks = [
        'dcent_mtd_map=$(cat /proc/mtd) || exit 1',
        'dcent_mtd_rows=$(printf "%s\\n" "$dcent_mtd_map" | '
        'awk \'NR == 1 && $0 ~ /^dev:/ { next } '
        'NF { $1=$1; print }\') || exit 1',
        f'[ "$dcent_mtd_rows" = {shlex.quote(expected)} ] || exit 1',
        '[ -c /dev/mtd6 ] && [ ! -L /dev/mtd6 ] || exit 1',
    ]
    for index, (name, size) in enumerate(SEVEN_MTD_ROWS):
        prefix = f'/sys/class/mtd/mtd{index}/'
        for attribute, value in (('name', name), ('size', size), ('erasesize', 131072)):
            checks.append(
                f'[ "$(cat {prefix}{attribute})" = {shlex.quote(str(value))} ] || exit 1'
            )
    return '( ' + '; '.join(checks) + '; )'


def amlogic_window_badblock_capacity_function(required_bytes: int) -> str:
    """Define a bad-block-aware capacity check for ``nandwrite -p`` in the mtd5 window.

    Unlike ``clean_amlogic_window_function()`` (which aborts on any single factory
    bad block anywhere in the 320-eraseblock window), ``nandwrite -p`` safely skips
    bad eraseblocks. This guard still fails closed on:
      - unreadable / incomplete ``mtdinfo -M /dev/mtd5`` output,
      - bad-block count drift between sysfs and ``mtdinfo``,
      - any read-only (``RO``) eraseblock inside the window, or
      - fewer good eraseblocks in ``[first, stop)`` than needed to hold
        ``required_bytes``.
    """
    if required_bytes <= 0:
        raise ValueError("required_bytes must be positive")
    start = AMLOGIC_ROOTFS_OFFSET // ERASE_BYTES
    stop = start + AMLOGIC_ROOTFS_ERASE_BLOCKS
    total = SIX_MTD_ROWS[5][1] // ERASE_BYTES
    needed_blocks = (required_bytes + ERASE_BYTES - 1) // ERASE_BYTES
    awk = r'''
        /error!|could not|unavailable/ { exit 1 }
        /^Bad blocks are allowed:[ \t]+true$/ { allowed++; next }
        /^Eraseblock map:[ \t]*$/ { if (map++) exit 1; next }
        !map { next }
        {
            for (i = 1; i <= NF;) {
                if (i + 1 > NF || $i != sprintf("%d:", block) ||
                    $(i + 1) != sprintf("%08x", block * erase)) exit 1
                i += 2
                readonly = (i <= NF && $i == "RO")
                if (readonly) i++
                damaged = (i <= NF && $i == "BAD")
                if (damaged) { bad++; i++ }
                if (block >= first && block < stop) {
                    if (readonly) exit 1
                    if (!damaged) good++
                }
                block++
            }
        }
        END {
            if (allowed != 1 || map != 1 || block != total || bad != reported) exit 1
            if (good < needed) exit 1
        }
    '''
    return (
        'dcent_amlogic_window_capacity() ( '
        'before=$(cat /sys/class/mtd/mtd5/bad_blocks) || exit 1; '
        'case "$before" in ""|*[!0-9]*) exit 1;; esac; '
        'blocks=$(LC_ALL=C mtdinfo -M /dev/mtd5 2>&1) || exit 1; '
        'after=$(cat /sys/class/mtd/mtd5/bad_blocks) || exit 1; '
        '[ "$before" = "$after" ] || exit 1; '
        'printf "%s\\n" "$blocks" | '
        f'awk -v first={start} -v stop={stop} -v total={total} '
        f'-v erase={ERASE_BYTES} -v needed={needed_blocks} '
        f'-v reported="$before" {shlex.quote(awk)}; '
        '); '
    )


def recovery_flag_eb_guard_function() -> str:
    """Verify the single recovery-flag eraseblock (mtd5+0x04D00000) is clean (not RO/BAD)."""
    flag_block = AMLOGIC_RECOVERY_FLAG_OFFSET // ERASE_BYTES
    total = SIX_MTD_ROWS[5][1] // ERASE_BYTES
    awk = r'''
        /error!|could not|unavailable/ { exit 1 }
        /^Bad blocks are allowed:[ \t]+true$/ { allowed++; next }
        /^Eraseblock map:[ \t]*$/ { if (map++) exit 1; next }
        !map { next }
        {
            for (i = 1; i <= NF;) {
                if (i + 1 > NF || $i != sprintf("%d:", block) ||
                    $(i + 1) != sprintf("%08x", block * erase)) exit 1
                i += 2
                readonly = (i <= NF && $i == "RO")
                if (readonly) i++
                damaged = (i <= NF && $i == "BAD")
                if (damaged) { bad++; i++ }
                if (block == target && (readonly || damaged)) exit 1
                block++
            }
        }
        END { if (allowed != 1 || map != 1 || block != total || bad != reported) exit 1 }
    '''
    return (
        'dcent_recovery_flag_eb_clean() ( '
        'before=$(cat /sys/class/mtd/mtd5/bad_blocks) || exit 1; '
        'case "$before" in ""|*[!0-9]*) exit 1;; esac; '
        'blocks=$(LC_ALL=C mtdinfo -M /dev/mtd5 2>&1) || exit 1; '
        'after=$(cat /sys/class/mtd/mtd5/bad_blocks) || exit 1; '
        '[ "$before" = "$after" ] || exit 1; '
        'printf "%s\\n" "$blocks" | '
        f'awk -v target={flag_block} -v total={total} '
        f'-v erase={ERASE_BYTES} -v reported="$before" {shlex.quote(awk)}; '
        '); '
    )
