"""Signed Toolbox update discovery. No artifact download or install executor."""
from __future__ import annotations

import asyncio
import hashlib
from importlib import resources
import platform
import struct
import sys

import httpx

from dcent_toolbox.core import channel_feed as wire

FeedError = wire.FeedError
PLATFORMS = {
    "windows-x86_64": "windows-installer",
    "macos-x86_64": "macos-pkg",
    "macos-arm64": "macos-pkg",
}
MAX_INSTALLER_BYTES = 2 * 1024**3
FETCH_TIMEOUT_SECONDS = 8
FIELDS = frozenset(("platform_target", "version", "minimum_version", "release_channel",
                    "artifact_kind", "sha256", "url", "size"))
POLICY_NAME = "toolbox_update_policy.json"


def platform_target() -> str:
    # Process architecture deliberately matters: a translated x86_64 process
    # receives its own artifact. Never alias Windows ARM to an x86 release.
    if struct.calcsize("P") != 8:
        raise FeedError("Toolbox native updates require an exact 64-bit process")
    pair = (sys.platform, platform.machine().lower())
    result = {("win32", "amd64"): "windows-x86_64",
              ("win32", "x86_64"): "windows-x86_64",
              ("darwin", "x86_64"): "macos-x86_64",
              ("darwin", "arm64"): "macos-arm64"}.get(pair)
    if result is None:
        raise FeedError("no Toolbox update target for this platform/architecture")
    return result


def validate_payload(payload: dict, channel: str) -> dict:
    wire._fields(payload, {"schema", "product", "release_channel", "source_commit", "targets"}, "Toolbox payload")
    if (channel not in wire.CHANNELS or type(payload["schema"]) is not int
            or payload["schema"] != 1 or payload["product"] != "DCENT_TOOLBOX"
            or payload["release_channel"] != channel
            or not (wire._hex(payload["source_commit"], 40) or wire._hex(payload["source_commit"], 64))
            or not isinstance(payload["targets"], list) or not 1 <= len(payload["targets"]) <= len(PLATFORMS)):
        raise FeedError("invalid Toolbox feed identity/channel/count")
    seen = set()
    for row in payload["targets"]:
        wire._fields(row, FIELDS, "Toolbox target")
        if any(not isinstance(row[field], str) for field in FIELDS - {"size"}):
            raise FeedError("Toolbox target text fields must be strings")
        target = row["platform_target"]
        if (target not in PLATFORMS or target in seen or row["artifact_kind"] != PLATFORMS[target]
                or row["release_channel"] != channel):
            raise FeedError("unknown, duplicate or mismatched Toolbox target")
        seen.add(target)
        if (type(row["size"]) is not int or not 0 < row["size"] <= MAX_INSTALLER_BYTES
                or not wire._hex(row["sha256"], 64)):
            raise FeedError("invalid Toolbox installer size/digest")
        wire.https_url(row["url"])
        if wire.version(row["minimum_version"]) > wire.version(row["version"]):
            raise FeedError("Toolbox release predates its minimum version")
    return payload


def check(raw: bytes, key: bytes, channel: str, target: str, current: str) -> dict:
    """Return an authenticated selection, never permission to execute it."""
    if target not in PLATFORMS:
        raise FeedError("unsupported local Toolbox platform")
    current_version = wire.version(current)
    payload = validate_payload(wire.verify_envelope(raw, key), channel)
    row = next((row for row in payload["targets"] if row["platform_target"] == target), None)
    status = "platform_unavailable"
    if row:
        status = "up_to_date"
        if current_version < wire.version(row["minimum_version"]):
            status = "minimum_version_not_met"
        elif wire.version(row["version"]) > current_version:
            status = "update_available"
    return {"status": status, "product": "DCENT_TOOLBOX", "platform_target": target,
            "release_channel": channel, "current_version": current,
            "source_commit": payload["source_commit"], "feed_sha256": hashlib.sha256(raw).hexdigest(),
            "update": row if status == "update_available" else None,
            "automatic_install": False}


def validate_policy(value: dict, target: str) -> dict:
    wire._fields(value, {"schema", "product", "platform_target", "release_channel", "public_key", "feed_url"}, "Toolbox trust policy")
    if (type(value["schema"]) is not int or value["schema"] != 1
            or value["product"] != "DCENT_TOOLBOX" or value["platform_target"] != target
            or not isinstance(value["release_channel"], str) or value["release_channel"] not in wire.CHANNELS
            or not wire._hex(value["public_key"], 64)):
        raise FeedError("invalid packaged Toolbox trust policy")
    wire.https_url(value["feed_url"])
    return value


def packaged_policy(target: str) -> dict:
    path = resources.files("dcent_toolbox.data").joinpath(POLICY_NAME)
    try:
        with path.open("rb") as stream:
            raw = stream.read(4097)
    except FileNotFoundError as error:
        raise FeedError("signed update check unavailable: this build has no packaged trust policy") from error
    if not 0 < len(raw) <= 4096:
        raise FeedError("packaged Toolbox trust policy exceeds bound")
    return validate_policy(wire.strict_json(raw), target)


async def fetch(url: str, *, _transport=None) -> bytes:
    """One HTTPS request with a total deadline and a decoded-body byte cap."""
    wire.https_url(url)

    async def request():
        async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False,
                                     transport=_transport) as client:
            async with client.stream("GET", url, headers={"Accept-Encoding": "identity"}) as response:
                if response.status_code != 200 or response.headers.get("content-encoding", "identity") != "identity":
                    raise FeedError("Toolbox feed requires a direct HTTP 200 identity response")
                length = response.headers.get("content-length")
                if length is not None and (not length.isdecimal() or not 0 < int(length) <= wire.MAX_FEED_BYTES):
                    raise FeedError("Toolbox feed response exceeds input bound")
                result = bytearray()
                async for chunk in response.aiter_bytes():
                    result.extend(chunk)
                    if len(result) > wire.MAX_FEED_BYTES:
                        raise FeedError("Toolbox feed body exceeds input bound")
                if not result:
                    raise FeedError("empty Toolbox feed")
                return bytes(result)
    try:
        return await asyncio.wait_for(request(), FETCH_TIMEOUT_SECONDS)
    except (httpx.HTTPError, asyncio.TimeoutError) as error:
        raise FeedError("Toolbox signed feed request failed or timed out") from error
