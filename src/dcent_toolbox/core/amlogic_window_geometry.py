# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Live geometry guard for the retained six-partition Amlogic writer.

The mtd5 window belongs to the exact S19k stock-system layout recorded in
scripts/lib/am3_geometry.sh. Classic/A126/Plus120 use a different seven-row
layout: mtd5 is config and mtd6 is nvdata. A model name or a prior backup must
never substitute for checking the current kernel's map before erasure.
"""

import shlex


SIX_MTD_ROWS = (
    ('bootloader', 0x00200000),
    ('tpl', 0x00800000),
    ('stock_system', 0x03200000),
    ('stock_config', 0x00500000),
    ('overlay', 0x02000000),
    ('system', 0x09900000),
)


def six_mtd_write_guard() -> str:
    """Return a read-only shell subshell that must succeed before a write.

All paths and expected values are fixed. There is no environment override or
caller-supplied geometry. Keep this in the same command as erase/write so the
destructive operation rechecks geometry even if an earlier plan was valid.
"""
    expected = '\n'.join(
        f'mtd{index}: {size:08x} 00020000 "{name}"'
        for index, (name, size) in enumerate(SIX_MTD_ROWS)
    )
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
