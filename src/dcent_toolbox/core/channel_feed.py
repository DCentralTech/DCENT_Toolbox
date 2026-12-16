"""Strict signed DCENT_OS release discovery; never installation authority.

The Ed25519 key is supplied independently of the document. These exact wire
fields are shared with dcent-schema::update::ChannelFeed and the device reader.
No network access or installer selection occurs in this module.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROFILE = "dcentos.signed-channel-feed/v1"
MAX_FEED_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 64 * 1024**3
CHANNELS = frozenset(("beta", "stable"))
KINDS = frozenset(("sysupgrade-tar", "native-sd-image", "sd-payload-tar", "cv1835-overlay-cpio"))
ROUTES = frozenset(("first_install_and_self_update", "self_update_only", "sd_trial_boot_only", "operator_staged"))
TARGET_FIELDS = frozenset(("board_target", "version", "minimum_version", "release_channel",
                          "artifact_kind", "install_route", "hardware_recipe", "sha256", "url", "size"))
OPTIONAL_TARGET_FIELDS = frozenset(("yanked",))
PAYLOAD_FIELDS = frozenset(("schema", "product", "release_channel", "source_commit", "targets"))
OPTIONAL_PAYLOAD_FIELDS = frozenset(("revoked_key_ids", "revoked_releases"))
_RELEASE_ID = re.compile(r"\A[A-Za-z0-9._+-]{1,128}\Z")
_VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z")


class FeedError(ValueError):
    pass


def strict_json(raw: bytes | str) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise FeedError(f"duplicate channel field: {key}")
            result[key] = value
        return result
    def invalid_constant(value):
        raise FeedError(f"non-JSON channel value: {value}")
    try:
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="strict")
        document = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (ValueError, UnicodeError) as error:
        raise FeedError(f"malformed channel document: {error}") from error
    if not isinstance(document, dict):
        raise FeedError("channel document must be an object")
    return document


def _fields(value: dict, expected: set | frozenset, label: str) -> None:
    if not isinstance(value, dict) or value.keys() != expected:
        raise FeedError(f"{label} has missing or unknown fields")


def _hex(value: str, length: int) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(f"[0-9a-f]{{{length}}}", value))


def https_url(value: str) -> str:
    if (not isinstance(value, str) or not 0 < len(value) <= 2048
            or any(ord(char) <= 32 or ord(char) >= 127 or char == "\\" for char in value)):
        raise FeedError("channel URL must be bounded ASCII HTTPS")
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme == "https" and parsed.hostname and not parsed.username
                 and not parsed.password and not parsed.query and not parsed.fragment)
        parsed.port  # Reject malformed ports now, before any request.
    except ValueError as error:
        raise FeedError("malformed channel URL") from error
    if not valid:
        raise FeedError("channel URL requires HTTPS without credentials, query or fragment")
    return value


def version(value: str) -> tuple:
    if not isinstance(value, str) or len(value) > 128:
        raise FeedError("invalid bounded semantic version")
    match = _VERSION.fullmatch(value)
    if not match:
        raise FeedError("release version must use canonical semantic version syntax")
    if any(int(match[index]) > 2**64 - 1 for index in (1, 2, 3)):
        raise FeedError("semantic version component exceeds u64")
    pre = match[4]
    parts = []
    if pre is not None:
        for part in pre.split("."):
            if part.isdigit():
                if len(part) > 1 and part.startswith("0"):
                    raise FeedError("numeric prerelease identifier has a leading zero")
                parts.append((0, int(part)))
            else:
                parts.append((1, part))
    # Semver build metadata does not change precedence.
    return (int(match[1]), int(match[2]), int(match[3]), pre is None, tuple(parts))


def validate_payload(payload: dict, channel: str) -> dict:
    if (not isinstance(payload, dict) or not PAYLOAD_FIELDS <= set(payload)
            or set(payload) - PAYLOAD_FIELDS - OPTIONAL_PAYLOAD_FIELDS):
        raise FeedError("channel payload has missing or unknown fields")
    if (not isinstance(channel, str) or channel not in CHANNELS or type(payload["schema"]) is not int or payload["schema"] != 1
            or payload["product"] != "DCENT_OS" or payload["release_channel"] != channel
            or not (_hex(payload["source_commit"], 40) or _hex(payload["source_commit"], 64))
            or not isinstance(payload["targets"], list) or not 1 <= len(payload["targets"]) <= 256):
        raise FeedError("invalid channel payload identity/count")
    if "revoked_key_ids" in payload:
        rev_keys = payload["revoked_key_ids"]
        if (not isinstance(rev_keys, list) or len(rev_keys) > 256
                or any(not _hex(item, 64) for item in rev_keys)):
            raise FeedError("revoked_key_ids must be a bounded list of 64-char lowercase hex IDs")
    if "revoked_releases" in payload:
        rev_rels = payload["revoked_releases"]
        if (not isinstance(rev_rels, list) or len(rev_rels) > 256
                or any(not isinstance(item, str) or not _RELEASE_ID.fullmatch(item) for item in rev_rels)):
            raise FeedError("revoked_releases must be a bounded list of release identifiers")
    boards = set()
    for row in payload["targets"]:
        if (not isinstance(row, dict) or not TARGET_FIELDS <= set(row)
                or set(row) - TARGET_FIELDS - OPTIONAL_TARGET_FIELDS):
            raise FeedError("channel target has missing or unknown fields")
        if "yanked" in row and type(row["yanked"]) is not bool:
            raise FeedError("channel target yanked field must be a JSON boolean")
        if any(not isinstance(row[field], str) for field in TARGET_FIELDS - {"size"}):
            raise FeedError("channel target text fields must be strings")
        board = row["board_target"]
        if (not isinstance(board, str) or not re.fullmatch(r"[a-z0-9-]{1,96}", board)
                or board in boards or row["release_channel"] != channel):
            raise FeedError("duplicate, malformed or foreign-channel target")
        boards.add(board)
        if row["artifact_kind"] not in KINDS or row["install_route"] not in ROUTES:
            raise FeedError("unknown channel artifact/install route")
        recipe = row["hardware_recipe"]
        if recipe not in ("board-default", "am2-s19j-xil25-loki") or (recipe != "board-default" and board != "am2-s19j"):
            raise FeedError("hardware recipe does not match exact channel board")
        if (type(row["size"]) is not int or not 0 < row["size"] <= MAX_ARTIFACT_BYTES
                or not _hex(row["sha256"], 64)):
            raise FeedError("invalid channel artifact size/digest")
        https_url(row["url"])
        if version(row["minimum_version"]) > version(row["version"]):
            raise FeedError("release version is older than its minimum update version")
    return payload


def verify_envelope(raw: bytes, public_key: bytes) -> dict:
    """Authenticate the shared envelope before a product-specific schema join."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_FEED_BYTES:
        raise FeedError("channel feed exceeds input bound")
    envelope = strict_json(raw)
    _fields(envelope, {"profile", "payload", "signature"}, "channel envelope")
    if envelope["profile"] != PROFILE or not isinstance(envelope["payload"], str) or not envelope["payload"]:
        raise FeedError("unsupported channel feed profile/payload")
    if not _hex(envelope["signature"], 128):
        raise FeedError("channel signature requires 64 bytes of lowercase hex")
    try:
        signed = envelope["payload"].encode("utf-8", errors="strict")
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(envelope["signature"]), signed)
    except (ValueError, InvalidSignature, UnicodeError) as error:
        raise FeedError("channel signature verification failed") from error
    return strict_json(signed)


def verify(raw: bytes, public_key: bytes, channel: str) -> dict:
    return validate_payload(verify_envelope(raw, public_key), channel)


def read_bounded(path: Path, maximum: int) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= maximum:
        raise FeedError("channel input must be a bounded regular file")
    with path.open("rb") as stream:
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise FeedError("channel input grew beyond its bound")
    return data


def public_key(path: Path) -> bytes:
    raw = read_bounded(path, 4096)
    if raw.startswith(b"-----BEGIN PUBLIC KEY-----"):
        key = serialization.load_pem_public_key(raw)
        if not isinstance(key, Ed25519PublicKey):
            raise FeedError("channel requires an Ed25519 public key")
        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    try:
        text = raw.decode("ascii").strip()
    except UnicodeError as error:
        raise FeedError("invalid channel public key") from error
    if not _hex(text, 64):
        raise FeedError("channel public key must be PEM or lowercase raw hex")
    return bytes.fromhex(text)


def load(path: Path, key_path: Path, channel: str) -> tuple[dict, str]:
    raw = read_bounded(path, MAX_FEED_BYTES)
    return verify(raw, public_key(key_path), channel), hashlib.sha256(raw).hexdigest()
