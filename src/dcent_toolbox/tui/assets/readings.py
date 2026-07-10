# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bundled local readings surfaced as TUI command-palette easter eggs."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources


@dataclass(frozen=True)
class Reading:
    """Metadata plus local text for a bundled operator reading."""

    id: str
    title: str
    author: str
    source_url: str
    license: str
    filename: str
    description: str
    text: str


@dataclass(frozen=True)
class ReadingMeta:
    """Static metadata used before loading the packaged text payload."""

    id: str
    title: str
    author: str
    source_url: str
    license: str
    filename: str
    description: str


READING_META: dict[str, ReadingMeta] = {
    "cyberspace-independence": ReadingMeta(
        id="cyberspace-independence",
        title="A Declaration of the Independence of Cyberspace",
        author="John Perry Barlow",
        source_url="https://www.eff.org/cyberspace-independence",
        license="CC BY, as marked by the Electronic Frontier Foundation page footer",
        filename="cyberspace-independence.txt",
        description="EFF cyberspace declaration, bundled for offline TUI reading.",
    ),
    "bitcoin-whitepaper": ReadingMeta(
        id="bitcoin-whitepaper",
        title="Bitcoin: A Peer-to-Peer Electronic Cash System",
        author="Satoshi Nakamoto",
        source_url="https://bitcoin.org/bitcoin.pdf",
        license="MIT License, as stated by bitcoin.org for the Bitcoin project",
        filename="bitcoin-whitepaper.txt",
        description="Text extraction of the bundled Bitcoin whitepaper PDF.",
    ),
}


def list_readings() -> list[ReadingMeta]:
    """Return bundled reading metadata in deterministic command order."""
    return [READING_META[key] for key in sorted(READING_META)]


def load_reading(reading_id: str) -> Reading:
    """Load a bundled reading from package data."""
    try:
        meta = READING_META[reading_id]
    except KeyError as exc:
        raise ValueError(f"unknown reading: {reading_id}") from exc
    path = resources.files(__package__).joinpath("readings", meta.filename)
    text = path.read_text(encoding="utf-8")
    return Reading(
        id=meta.id,
        title=meta.title,
        author=meta.author,
        source_url=meta.source_url,
        license=meta.license,
        filename=meta.filename,
        description=meta.description,
        text=text,
    )


__all__ = ["Reading", "ReadingMeta", "READING_META", "list_readings", "load_reading"]
