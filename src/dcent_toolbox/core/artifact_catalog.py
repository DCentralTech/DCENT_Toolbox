# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pinned DCENT_OS customer-package identities. No invented public URLs.

Hashes are the committed Xilinx public-beta ledger
(internal development notes).
``verify_beta_xil_publication_urls.sh`` still requires the operator to pass
``--s9-url`` / ``--s19jpro-url`` because no immutable HTTPS URL is published.
Historical pins retain ``url=None`` and ``url_status=unpublished``. An explicitly
configured signed channel feed supplies current URLs without changing any
independent installer, backup or device capability requirement.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

LOCAL_PIN_ENV = "DCENT_ARTIFACT_PIN_FILE"
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class PinnedPackage:
    """One customer-facing package whose bytes are known. URL may be absent."""

    filename: str
    sha256: str
    board_targets: tuple[str, ...]
    url: Optional[str] = None
    url_status: str = "unpublished"
    source: str = (
        "internal development notes"
    )
    version: Optional[str] = None
    minimum_version: Optional[str] = None
    size: Optional[int] = None
    release_channel: Optional[str] = None
    artifact_kind: Optional[str] = None
    install_route: Optional[str] = None
    hardware_recipe: Optional[str] = None

    def to_dict(self) -> dict[str, object]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "board_targets": list(self.board_targets),
            "url": self.url,
            "url_status": self.url_status,
            "source": self.source,
            "version": self.version,
            "minimum_version": self.minimum_version,
            "size": self.size,
            "release_channel": self.release_channel,
            "artifact_kind": self.artifact_kind,
            "install_route": self.install_route,
            "hardware_recipe": self.hardware_recipe,
        }


# Do not add github.com/DCentralTech/DCENT_OS/releases/... here. That URL is
# not a verified publication proof.
PINNED_PACKAGES: tuple[PinnedPackage, ...] = (
    PinnedPackage(
        filename="DCENTOS_XIL1_S9_beta20260617.tar",
        sha256="f2aaf9baef709126b7da124898b3d7243569b60f70481d22d35b582f23e70f63",
        board_targets=("am1-s9",),
    ),
    PinnedPackage(
        filename="DCENTOS_XIL3_S19jPro_beta20260617.tar",
        sha256="0b480552724149d061ec5382c0fb32e3c34ded28109d6da4b26a6c31f5b73cb1",
        board_targets=("am2-s19jpro-zynq",),
    ),
)


def _sku_bucket(text: str) -> str:
    token = re.sub(r"[^a-z0-9]+", "", (text or "").strip().lower())
    if "s19k" in token:
        return "s19k"
    if re.search(r"s21(?!j)", token):
        return "s21"
    return ""


def _catalog_board(target: str) -> str:
    from dcent_toolbox.core.device_capabilities import _canonicalize_known_target

    return _canonicalize_known_target(target)


def load_local_pins(path: str | os.PathLike[str] | None = None) -> tuple[PinnedPackage, ...]:
    """Load operator-declared local pins. URL-bearing rows are refused.

    A local pin is a filename + sha256 + catalog board_target. It is not a
    published download and is not Ed25519. Missing/unreadable files yield
    no pins (fail closed to the committed catalog only).
    """

    raw_path = str(path or os.environ.get(LOCAL_PIN_ENV) or "").strip()
    if not raw_path:
        return ()
    pin_path = Path(raw_path)
    try:
        payload = json.loads(pin_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ()
    rows = payload.get("pins") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        return ()
    loaded: list[PinnedPackage] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("url"):
            continue
        filename = str(row.get("filename") or "").strip()
        digest = str(row.get("sha256") or "").strip().lower()
        if not filename or not _SHA256_HEX.match(digest):
            continue
        boards_raw = row.get("board_targets") or row.get("board_target") or ()
        if isinstance(boards_raw, str):
            boards_raw = (boards_raw,)
        boards: list[str] = []
        for item in boards_raw:
            canon = _catalog_board(str(item or ""))
            if canon:
                boards.append(canon)
        if not boards:
            continue
        file_bucket = _sku_bucket(filename)
        if file_bucket == "s21" and any(_sku_bucket(board) == "s19k" for board in boards):
            continue
        if file_bucket == "s19k" and any(_sku_bucket(board) == "s21" for board in boards):
            continue
        loaded.append(
            PinnedPackage(
                filename=filename,
                sha256=digest,
                board_targets=tuple(dict.fromkeys(boards)),
                url=None,
                url_status="unpublished",
                source=f"local-pin:{pin_path.name}",
            )
        )
    return tuple(loaded)


def load_channel_pins(path: Path, key_path: Path, channel: str) -> tuple[PinnedPackage, ...]:
    """Read authenticated URL/hash metadata; never canonicalize board aliases."""
    from urllib.parse import unquote, urlsplit
    from dcent_toolbox.core.channel_feed import FeedError, load
    payload, digest = load(path, key_path, channel)
    pins = []
    for row in payload["targets"]:
        filename = unquote(urlsplit(row["url"]).path.rsplit("/", 1)[-1])
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", filename):
            raise FeedError("channel primary artifact URL has no safe filename")
        pins.append(PinnedPackage(filename=filename, sha256=row["sha256"],
            board_targets=(row["board_target"],), url=row["url"], url_status="signed_channel_feed",
            source="channel-feed-sha256:" + digest,
            **{field: row[field] for field in ("version", "minimum_version", "size", "release_channel",
                                              "artifact_kind", "install_route", "hardware_recipe")}))
    return tuple(pins)


def all_pins() -> tuple[PinnedPackage, ...]:
    """Explicit signed channel selection precedes unchanged historical pins.

    Missing/bad configured feed trust fails closed; it never silently returns
    an old local pin as a substitute for a failed authenticated channel read.
    """
    path = os.environ.get("DCENT_CHANNEL_FEED_FILE")
    key = os.environ.get("DCENT_CHANNEL_PUBLIC_KEY_FILE")
    channel = os.environ.get("DCENT_CHANNEL")
    current = ()
    if path or key or channel:
        if not (path and key and channel):
            from dcent_toolbox.core.channel_feed import FeedError
            raise FeedError("channel catalog requires feed file, independent public key and channel")
        current = load_channel_pins(Path(path), Path(key), channel)

    return current + PINNED_PACKAGES + load_local_pins()


def pinned_package_for(
    *,
    board_target: str,
    expected_filenames: tuple[str, ...] = (),
) -> PinnedPackage | None:
    """Return the pin that matches both the board and an expected filename."""

    board = (board_target or "").strip()
    if not board:
        return None
    allowed = {name.lower() for name in expected_filenames} if expected_filenames else None
    for pin in all_pins():
        if board not in pin.board_targets:
            continue
        if allowed is not None and pin.filename.lower() not in allowed:
            continue
        return pin
    return None


def pin_by_filename(filename: str) -> PinnedPackage | None:
    name = (filename or "").strip().lower()
    if not name:
        return None
    for pin in all_pins():
        if pin.filename.lower() == name:
            return pin
    return None
