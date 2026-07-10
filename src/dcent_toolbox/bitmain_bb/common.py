# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Common plan primitives for Bitmain BB-platform adapters."""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Iterable, Mapping

BB_PLATFORM = "am3-bb"
BB_BOARD_TARGET = "am3-bb-s19jpro"

BB_DEFAULT_SSH_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("miner", "miner"),
    ("miner", "root"),
    ("miner", "admin"),
    ("miner", "bitmain"),
    ("miner", "antminer"),
    ("miner", ""),
)

BB_TTY_MAP: Mapping[int, str] = {
    0: "/dev/ttyO1",
    1: "/dev/ttyO2",
    2: "/dev/ttyO4",
    3: "/dev/ttyO5",
}

BB_STOCK_UPDATE_PORT = 22322
BB_STOCK_UPDATE_PORT_HEX = "5732"


@dataclass(frozen=True)
class ForbiddenArtifact:
    name: str
    reason: str


FORBIDDEN_STOCK_ARTIFACTS: tuple[ForbiddenArtifact, ...] = (
    ForbiddenArtifact("uart_trans.ko", "proprietary kernel UART transport"),
    ForbiddenArtifact("monitor-ipsig", "stock IP reporter/recovery helper"),
    ForbiddenArtifact("S65monitor-ipsig", "stock IP reporter init script"),
    ForbiddenArtifact("daemons", "stock CGI update/control daemon"),
    ForbiddenArtifact("daemonc", "stock CGI update/control client"),
    ForbiddenArtifact("update-daemon", "stock unauthenticated update daemon"),
    ForbiddenArtifact("S67update-daemon", "stock update daemon init script"),
    ForbiddenArtifact("updateporc.sh", "stock update procedure script"),
)


@dataclass(frozen=True)
class CommandPlan:
    name: str
    commands: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    destructive: bool = False
    requires_operator_confirmation: bool = False

    @property
    def contains_forbidden_stock_artifact(self) -> bool:
        return contains_forbidden_stock_artifact(self.commands)


def shell_quote(value: str) -> str:
    return shlex.quote(value)


def contains_forbidden_stock_artifact(commands: Iterable[str]) -> bool:
    text = "\n".join(commands).lower()
    return any(artifact.name.lower() in text for artifact in FORBIDDEN_STOCK_ARTIFACTS)


def forbidden_artifact_names() -> tuple[str, ...]:
    return tuple(artifact.name for artifact in FORBIDDEN_STOCK_ARTIFACTS)
