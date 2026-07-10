# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only UART surface probes for Bitmain BB units."""

from __future__ import annotations

from .common import BB_TTY_MAP, CommandPlan


def tty_paths() -> tuple[str, ...]:
    return tuple(BB_TTY_MAP[index] for index in sorted(BB_TTY_MAP))


def build_uart_probe_plan() -> CommandPlan:
    ttys = " ".join(tty_paths())
    return CommandPlan(
        name="bitmain-bb-uart-read-only-probe",
        commands=(
            f"for tty in {ttys}; do [ -e \"$tty\" ] && echo \"$tty present\" || echo \"$tty missing\"; done",
            "find /lib/modules -name uart_trans.ko -type f -print",
            "lsmod | grep -w uart_trans || true",
            "test -d /sys/class/tty && ls -d /sys/class/tty/ttyO* 2>/dev/null || true",
        ),
        notes=(
            "Read-only surface check only.",
            "Does not stop cgminer, load/unload modules, or open chain UARTs.",
        ),
    )
