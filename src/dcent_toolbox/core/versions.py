# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Version management — device version fetching, GitHub release checks, changelog parsing."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dcent_toolbox.transport.http import http_get_json

# Default GitHub repo for DCENT_OS family releases, including DCENT_OS for ESP.
GITHUB_REPO = "DCentralTech/DCENT_OS"
GITHUB_RELEASES_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases"

# Local manifest search paths (checked in order)
MANIFEST_SEARCH_PATHS = [
    Path.cwd() / "versions.json",
    Path.home() / ".dcent" / "versions.json",
    Path(__file__).parent.parent / "data" / "versions.json",
]


@dataclass
class VersionEntry:
    """A single version's changelog entry (keepachangelog format)."""

    version: str
    date: str = ""
    changes: dict[str, list[str]] = field(default_factory=dict)
    # changes keys: "Added", "Changed", "Fixed", "Removed", "Breaking", "Security", etc.

    @property
    def is_breaking(self) -> bool:
        """True if this version has breaking changes."""
        return bool(self.changes.get("Breaking"))

    @property
    def summary(self) -> str:
        """One-line summary: count of changes per category."""
        parts = []
        for cat, items in self.changes.items():
            if items:
                parts.append(f"{len(items)} {cat.lower()}")
        return ", ".join(parts) if parts else "No details"

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-friendly dict."""
        return {
            "version": self.version,
            "date": self.date,
            "changes": self.changes,
        }


async def get_device_version(ip: str, timeout: float = 5.0) -> str | None:
    """Fetch the running firmware version from a BitAxe/DCENT_axe device.

    Tries /api/system/info first (AxeOS/DCENT_axe), then /api/info (DCENT_OS).

    Returns:
        Version string (e.g. "v0.2.1") or None if unreachable.
    """
    # AxeOS / DCENT_axe endpoint
    data = await http_get_json(f"http://{ip}/api/system/info", timeout=timeout)
    if data and "version" in data:
        version = data["version"]
        return version if version.startswith("v") else f"v{version}"

    # DCENT_OS endpoint fallback
    data = await http_get_json(f"http://{ip}/api/info", timeout=timeout)
    if data and "version" in data:
        version = data["version"]
        return version if version.startswith("v") else f"v{version}"

    return None


async def get_latest_version(
    manual_version: str | None = None,
) -> tuple[str | None, str]:
    """Get the latest known firmware version.

    Checks in order:
    1. Manual override (--latest flag)
    2. Local versions.json manifest
    3. GitHub releases API

    Returns:
        (version_string, source_description) or (None, error_message).
    """
    if manual_version:
        v = manual_version if manual_version.startswith("v") else f"v{manual_version}"
        return v, "manual"

    # Try local manifest
    for manifest_path in MANIFEST_SEARCH_PATHS:
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                latest = manifest.get("latest", manifest.get("version"))
                if latest:
                    v = latest if latest.startswith("v") else f"v{latest}"
                    return v, f"manifest ({manifest_path})"
            except (json.JSONDecodeError, OSError):
                continue

    # Try GitHub releases API
    data = await http_get_json(
        f"{GITHUB_RELEASES_URL}/latest",
        timeout=10.0,
    )
    if data and "tag_name" in data:
        tag = data["tag_name"]
        v = tag if tag.startswith("v") else f"v{tag}"
        return v, "GitHub"

    return None, "could not determine latest version"


async def get_github_release_notes(
    version: str | None = None,
) -> list[VersionEntry]:
    """Fetch release notes from GitHub releases API.

    Args:
        version: Specific version to fetch, or None for all releases.

    Returns:
        List of VersionEntry objects.
    """
    if version:
        tag = version if version.startswith("v") else f"v{version}"
        data = await http_get_json(
            f"{GITHUB_RELEASES_URL}/tags/{tag}",
            timeout=10.0,
        )
        if data:
            return [_github_release_to_entry(data)]
        return []

    # Fetch all releases (paginated, first page)
    data = await http_get_json(
        f"{GITHUB_RELEASES_URL}?per_page=50",
        timeout=10.0,
    )
    if data and isinstance(data, list):
        return [_github_release_to_entry(r) for r in data]

    # The API returns a list but http_get_json expects dict —
    # handle raw response for list case
    import httpx
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{GITHUB_RELEASES_URL}?per_page=50")
            if resp.status_code == 200:
                releases = resp.json()
                if isinstance(releases, list):
                    return [_github_release_to_entry(r) for r in releases]
    except (httpx.HTTPError, OSError):
        pass

    return []


def _github_release_to_entry(release: dict[str, Any]) -> VersionEntry:
    """Convert a GitHub release JSON object to a VersionEntry."""
    tag = release.get("tag_name", "")
    version = tag if tag.startswith("v") else f"v{tag}"
    date = release.get("published_at", "")[:10]  # YYYY-MM-DD
    body = release.get("body", "") or ""

    # Parse the release body into categories
    changes = _parse_release_body(body)

    return VersionEntry(version=version, date=date, changes=changes)


def _parse_release_body(body: str) -> dict[str, list[str]]:
    """Parse a GitHub release body into categorized changes.

    Handles both keepachangelog format (### Added) and bullet lists.
    """
    changes: dict[str, list[str]] = {}
    current_category = "Changed"  # default if no headers

    for line in body.splitlines():
        line = line.strip()
        if not line:
            continue

        # Check for category header: ### Added, ## Fixed, etc.
        header_match = re.match(r'^#{1,4}\s+(\w+)', line)
        if header_match:
            current_category = header_match.group(1).capitalize()
            # Normalize common variants
            cat_map = {
                "Add": "Added", "Adds": "Added",
                "Change": "Changed", "Changes": "Changed", "Update": "Changed",
                "Fix": "Fixed", "Fixes": "Fixed", "Bugfix": "Fixed",
                "Remove": "Removed", "Removes": "Removed",
                "Break": "Breaking", "Breaks": "Breaking",
                "Security": "Security",
                "Deprecate": "Deprecated", "Deprecated": "Deprecated",
            }
            current_category = cat_map.get(current_category, current_category)
            continue

        # Check for bullet item
        bullet_match = re.match(r'^[-*+]\s+(.+)', line)
        if bullet_match:
            item = bullet_match.group(1).strip()
            changes.setdefault(current_category, []).append(item)

    return changes


def parse_changelog(path: str | Path) -> list[VersionEntry]:
    """Parse a CHANGELOG.md file in keepachangelog format.

    Expected format:
        # Changelog

        ## [v0.3.0] - 2026-03-20
        ### Added
        - New feature X
        ### Fixed
        - Bug Y

        ## [v0.2.1] - 2026-03-17
        ### Changed
        - Updated Z

    Returns:
        List of VersionEntry, newest first.
    """
    path = Path(path)
    if not path.is_file():
        return []

    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []

    entries: list[VersionEntry] = []
    current_entry: VersionEntry | None = None
    current_category = "Changed"

    for line in text.splitlines():
        # Version header: ## [v0.3.0] - 2026-03-20  or  ## v0.3.0 (2026-03-20)
        version_match = re.match(
            r'^##\s+\[?v?(\d+\.\d+\.\d+[^\]]*)\]?\s*[-–(]?\s*(\d{4}-\d{2}-\d{2})?',
            line,
        )
        if version_match:
            if current_entry:
                entries.append(current_entry)
            version = f"v{version_match.group(1)}"
            date = version_match.group(2) or ""
            current_entry = VersionEntry(version=version, date=date)
            current_category = "Changed"
            continue

        if current_entry is None:
            continue

        # Category header: ### Added
        cat_match = re.match(r'^###\s+(\w+)', line)
        if cat_match:
            current_category = cat_match.group(1).capitalize()
            continue

        # Bullet item
        bullet_match = re.match(r'^[-*+]\s+(.+)', line.strip())
        if bullet_match:
            item = bullet_match.group(1).strip()
            current_entry.changes.setdefault(current_category, []).append(item)

    if current_entry:
        entries.append(current_entry)

    return entries


def compare_versions(v1: str, v2: str) -> int:
    """Compare two semver strings.

    Returns:
        -1 if v1 < v2, 0 if equal, 1 if v1 > v2.
    """
    def _parse(v: str) -> tuple[int, ...]:
        v = v.lstrip("v")
        # Strip any pre-release suffix for comparison
        v = re.split(r'[-+]', v)[0]
        parts = v.split(".")
        return tuple(int(p) for p in parts if p.isdigit())

    p1, p2 = _parse(v1), _parse(v2)
    if p1 < p2:
        return -1
    if p1 > p2:
        return 1
    return 0


def scan_firmware_dir(path: str | Path) -> list[dict[str, str]]:
    """Scan a directory for firmware .bin files and extract version info.

    Attempts to extract version from filename patterns like:
        DCENT_axe-v0.2.1.bin, firmware-0.3.0.bin, etc.

    Returns:
        List of dicts with 'filename', 'version', 'size' keys.
    """
    path = Path(path)
    if not path.is_dir():
        return []

    results = []
    for f in sorted(path.glob("*.bin")):
        version_match = re.search(r'v?(\d+\.\d+\.\d+)', f.name)
        version = f"v{version_match.group(1)}" if version_match else "unknown"
        results.append({
            "filename": f.name,
            "version": version,
            "size": f"{f.stat().st_size:,}",
            "path": str(f),
        })

    return results
