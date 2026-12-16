# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed GitHub release manifest auto-fetch, Ed25519 + SHA-256 verification,
1-click verified bundle download, and Toolbox self-update check.

Security & Sovereignty guarantees:
- **HTTPS-only** for every manifest, signature, and asset URL (refuses plaintext
  HTTP, embedded credentials, and non-200 responses).
- **Ed25519 signature verification BEFORE trusting any manifest field**: uses
  ``cryptography`` or ``nacl`` when available and includes a strict RFC 8032
  pure-Python Ed25519 verifier fallback so verification works everywhere with
  zero C-extension dependency.
- **Streaming SHA-256 + exact byte-length verification**: downloads into a
  ``.part`` temporary file and atomically renames ONLY after the SHA-256 digest
  and exact size match the Ed25519-verified manifest; deletes ``.part`` on any
  mismatch.
- **Advisory self-update**: checks whether a newer signed ``DCENT_Toolbox``
  release exists using strict SemVer comparison, returning verified download
  metadata with ``automatic_install=False`` (never silently self-modifies).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import re
import ssl
import struct
import sys
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence


MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 1024
MAX_BUNDLE_BYTES = 2 * 1024 * 1024 * 1024
DEFAULT_TIMEOUT_S = 15.0

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SEMVER_RE = re.compile(
    r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


class ReleaseManifestError(ValueError):
    """Raised when a signed release manifest, signature, or bundle fails validation."""


# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 verification (used as fallback when cryptography
# / PyNaCl is absent, e.g. minimal Python environments).
# ---------------------------------------------------------------------------

_ED25519_Q = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_Q - 2, _ED25519_Q)) % _ED25519_Q
_ED25519_I = pow(2, (_ED25519_Q - 1) // 4, _ED25519_Q)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _ED25519_Q:
        return None
    x2 = (y * y - 1) * pow((_ED25519_D * y * y + 1) % _ED25519_Q, _ED25519_Q - 2, _ED25519_Q) % _ED25519_Q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_ED25519_Q + 3) // 8, _ED25519_Q)
    if (x * x - x2) % _ED25519_Q != 0:
        x = (x * _ED25519_I) % _ED25519_Q
    if (x * x - x2) % _ED25519_Q != 0:
        return None
    if (x & 1) != sign:
        x = _ED25519_Q - x
    return x


def _ed_point_decompress(encoded: bytes) -> Optional[tuple[int, int, int, int]]:
    if len(encoded) != 32:
        return None
    val = int.from_bytes(encoded, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_Q)


def _ed_point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    q = _ED25519_Q
    a = ((y1 - x1) * (y2 - x2)) % q
    b = ((y1 + x1) * (y2 + x2)) % q
    c = (2 * _ED25519_D * t1 * t2) % q
    d = (2 * z1 * z2) % q
    e = (b - a) % q
    f = (d - c) % q
    g = (d + c) % q
    h = (b + a) % q
    return ((e * f) % q, (g * h) % q, (f * g) % q, (e * h) % q)


def _ed_point_mul(s: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    addend = p
    while s > 0:
        if s & 1:
            res = _ed_point_add(res, addend)
        addend = _ed_point_add(addend, addend)
        s >>= 1
    return res


def _ed_point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    q = _ED25519_Q
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % q == 0) and (
        (p1[1] * p2[2] - p2[1] * p1[2]) % q == 0
    )


_ED25519_BY = (4 * pow(5, _ED25519_Q - 2, _ED25519_Q)) % _ED25519_Q
_ED25519_BX = _ed_recover_x(_ED25519_BY, 0)
assert _ED25519_BX is not None
_ED25519_B = (_ED25519_BX, _ED25519_BY, 1, (_ED25519_BX * _ED25519_BY) % _ED25519_Q)


def ed25519_verify_pure(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict RFC 8032 Ed25519 verification in pure Python."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _ed_point_decompress(public_key)
    r_pt = _ed_point_decompress(signature[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED25519_L:
        return False
    h = int.from_bytes(
        hashlib.sha512(signature[:32] + public_key + message).digest(),
        "little",
    ) % _ED25519_L
    lhs = _ed_point_mul(s, _ED25519_B)
    rhs = _ed_point_add(r_pt, _ed_point_mul(h, a_pt))
    return _ed_point_equal(lhs, rhs)


def verify_ed25519_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature using cryptography/nacl if available, else RFC 8032 pure Python."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature

        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False
    except ImportError:
        pass

    try:
        from nacl.signing import VerifyKey  # type: ignore
        from nacl.exceptions import BadSignatureError  # type: ignore

        try:
            VerifyKey(public_key).verify(message, signature)
            return True
        except (BadSignatureError, ValueError):
            return False
    except ImportError:
        pass

    return ed25519_verify_pure(public_key, message, signature)


def parse_ed25519_public_key(key_input: bytes | str) -> bytes:
    """Parse a 32-byte raw key, 64-char hex string, or RFC 8410 SPKI PEM public key."""
    if isinstance(key_input, bytes):
        if len(key_input) == 32:
            return key_input
        text = key_input.decode("ascii", errors="strict").strip()
    else:
        text = key_input.strip()

    if _HEX64_RE.fullmatch(text):
        return bytes.fromhex(text)

    if "BEGIN PUBLIC KEY" in text and "END PUBLIC KEY" in text:
        body = "".join(
            line.strip()
            for line in text.splitlines()
            if line.strip() and not line.strip().startswith("-----")
        )
        der = base64.b64decode(body, validate=True)
        # RFC 8410 Ed25519 SPKI DER prefix: 30 2a 30 05 06 03 2b 65 70 03 21 00 (12 bytes) + 32-byte key
        spki_prefix = bytes.fromhex("302a300506032b6570032100")
        if len(der) != 44 or not der.startswith(spki_prefix):
            raise ReleaseManifestError("Invalid RFC 8410 Ed25519 SPKI PEM public key")
        return der[12:]

    raise ReleaseManifestError("Unsupported Ed25519 public key format (expected 32B raw, 64-hex, or SPKI PEM)")


def parse_ed25519_signature(sig_input: bytes | str) -> bytes:
    """Parse a 64-byte raw signature, 128-hex string, or base64 signature."""
    if isinstance(sig_input, bytes):
        if len(sig_input) == 64:
            return sig_input
        text = sig_input.decode("ascii", errors="strict").strip()
    else:
        text = sig_input.strip()

    if len(text) == 128 and re.fullmatch(r"[0-9a-fA-F]{128}", text):
        return bytes.fromhex(text)
    try:
        decoded = base64.b64decode(text, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ReleaseManifestError("Signature is neither 64-byte raw, 128-hex, nor valid base64") from exc
    if len(decoded) != 64:
        raise ReleaseManifestError(f"Ed25519 signature must be 64 bytes (got {len(decoded)})")
    return decoded


def validate_https_url(url: str) -> str:
    """Require a clean HTTPS URL with no embedded userinfo credentials."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ReleaseManifestError(f"Release URL must use https:// with a host: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ReleaseManifestError("Release URL must not embed credentials")
    return url


def parse_semver(version_str: str) -> tuple[int, int, int, int, tuple[tuple[int, Any], ...]]:
    """Parse SemVer 2.0.0 into a strictly comparable tuple (final > prerelease)."""
    m = _SEMVER_RE.fullmatch((version_str or "").strip())
    if not m:
        raise ReleaseManifestError(f"Invalid SemVer version: {version_str!r}")
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre = m.group(4)
    if pre is None:
        return (major, minor, patch, 1, ())
    parts: list[tuple[int, Any]] = []
    for token in pre.split("."):
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return (major, minor, patch, 0, tuple(parts))


# ---------------------------------------------------------------------------
# Signed Release Manifest + Verified 1-Click Bundle Download
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignedReleaseAsset:
    """One verified asset inside a signed GitHub release manifest."""

    name: str
    board_target: str
    artifact_kind: str
    url: str
    sha256: str
    size: int
    channel: str = "experimental"
    platform_target: str = ""
    minimum_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "board_target": self.board_target,
            "artifact_kind": self.artifact_kind,
            "url": self.url,
            "sha256": self.sha256,
            "size": self.size,
            "channel": self.channel,
            "platform_target": self.platform_target,
            "minimum_version": self.minimum_version,
        }


@dataclass(frozen=True)
class SignedReleaseManifest:
    """Ed25519-verified GitHub release manifest."""

    product: str
    version: str
    channel: str
    source_commit: str
    manifest_sha256: str
    signer_pubkey_hex: str
    signature_verified: bool
    assets: tuple[SignedReleaseAsset, ...]
    release_url: str = ""

    def find_asset(
        self,
        *,
        board_target: Optional[str] = None,
        platform_target: Optional[str] = None,
        artifact_kind: Optional[str] = None,
    ) -> Optional[SignedReleaseAsset]:
        for asset in self.assets:
            if board_target and asset.board_target != board_target:
                continue
            if platform_target and asset.platform_target != platform_target:
                continue
            if artifact_kind and asset.artifact_kind != artifact_kind:
                continue
            return asset
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "product": self.product,
            "version": self.version,
            "channel": self.channel,
            "source_commit": self.source_commit,
            "manifest_sha256": self.manifest_sha256,
            "signer_pubkey_hex": self.signer_pubkey_hex,
            "signature_verified": self.signature_verified,
            "release_url": self.release_url,
            "assets": [a.to_dict() for a in self.assets],
        }


def parse_and_verify_release_manifest(
    manifest_bytes: bytes,
    signature_bytes: bytes | str,
    trusted_public_keys: Sequence[bytes | str],
) -> SignedReleaseManifest:
    """Verify Ed25519 signature over raw manifest bytes, then validate all fields."""
    if not manifest_bytes or len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ReleaseManifestError("Release manifest is empty or exceeds size bound")
    if not trusted_public_keys:
        raise ReleaseManifestError("At least one trusted Ed25519 public key is required")

    sig = parse_ed25519_signature(signature_bytes)
    matched_key_hex: Optional[str] = None
    for raw_key in trusted_public_keys:
        pub = parse_ed25519_public_key(raw_key)
        if verify_ed25519_signature(pub, manifest_bytes, sig):
            matched_key_hex = pub.hex()
            break
    if matched_key_hex is None:
        raise ReleaseManifestError("Release manifest Ed25519 signature verification failed")

    try:
        payload = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseManifestError(f"Release manifest is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ReleaseManifestError("Release manifest root must be a JSON object")

    product = str(payload.get("product") or "").strip()
    version = str(payload.get("version") or "").strip()
    channel = str(payload.get("channel") or payload.get("release_channel") or "experimental").strip()
    source_commit = str(payload.get("source_commit") or "").strip()
    if not product or not version:
        raise ReleaseManifestError("Release manifest missing required product or version")
    parse_semver(version)

    raw_assets = payload.get("assets")
    if not isinstance(raw_assets, list) or not raw_assets:
        raise ReleaseManifestError("Release manifest must contain a non-empty assets list")

    assets: list[SignedReleaseAsset] = []
    seen_names: set[str] = set()
    for item in raw_assets:
        if not isinstance(item, dict):
            raise ReleaseManifestError("Release manifest asset entry must be an object")
        name = str(item.get("name") or "").strip()
        if not name or name in seen_names or "/" in name or "\\" in name or ".." in name:
            raise ReleaseManifestError(f"Invalid or duplicate asset name: {name!r}")
        seen_names.add(name)
        url = validate_https_url(str(item.get("url") or "").strip())
        digest = str(item.get("sha256") or "").strip().lower()
        if not _HEX64_RE.fullmatch(digest):
            raise ReleaseManifestError(f"Asset {name!r} has invalid SHA-256 digest")
        size = item.get("size")
        if type(size) is not int or not (0 < size <= MAX_BUNDLE_BYTES):
            raise ReleaseManifestError(f"Asset {name!r} has invalid byte size")
        assets.append(
            SignedReleaseAsset(
                name=name,
                board_target=str(item.get("board_target") or "").strip(),
                artifact_kind=str(item.get("artifact_kind") or "firmware").strip(),
                url=url,
                sha256=digest,
                size=size,
                channel=str(item.get("channel") or channel).strip(),
                platform_target=str(item.get("platform_target") or "").strip(),
                minimum_version=str(item.get("minimum_version") or "").strip(),
            )
        )

    release_url = str(payload.get("release_url") or "").strip()
    if release_url:
        validate_https_url(release_url)

    return SignedReleaseManifest(
        product=product,
        version=version,
        channel=channel,
        source_commit=source_commit,
        manifest_sha256=hashlib.sha256(manifest_bytes).hexdigest(),
        signer_pubkey_hex=matched_key_hex,
        signature_verified=True,
        assets=tuple(assets),
        release_url=release_url,
    )


def _default_https_fetch(url: str, max_bytes: int, timeout: float = DEFAULT_TIMEOUT_S) -> bytes:
    validate_https_url(url)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "DCENT-Toolbox/0.11.0",
            "Accept": "application/octet-stream, application/json",
            "Accept-Encoding": "identity",
            "Connection": "close",
        },
        method="GET",
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        status = getattr(resp, "status", 200)
        if status != 200:
            raise ReleaseManifestError(f"HTTPS fetch failed with status {status} for {url}")
        buf = bytearray()
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise ReleaseManifestError(f"Response from {url} exceeded {max_bytes} byte limit")
        return bytes(buf)


def fetch_signed_release_manifest(
    manifest_url: str,
    signature_url: str,
    trusted_public_keys: Sequence[bytes | str],
    *,
    fetch_fn: Optional[Callable[[str, int], bytes]] = None,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> SignedReleaseManifest:
    """Auto-fetch a signed GitHub release manifest and verify its Ed25519 signature."""
    validate_https_url(manifest_url)
    validate_https_url(signature_url)
    fetcher = fetch_fn or (lambda u, lim: _default_https_fetch(u, lim, timeout=timeout))
    manifest_bytes = fetcher(manifest_url, MAX_MANIFEST_BYTES)
    signature_bytes = fetcher(signature_url, MAX_SIGNATURE_BYTES)
    return parse_and_verify_release_manifest(manifest_bytes, signature_bytes, trusted_public_keys)


@dataclass(frozen=True)
class VerifiedDownloadResult:
    """Outcome of a 1-click SHA-256 + Ed25519 manifest-verified bundle download."""

    asset_name: str
    destination: Path
    sha256: str
    size: int
    signer_pubkey_hex: str
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_name": self.asset_name,
            "destination": str(self.destination),
            "sha256": self.sha256,
            "size": self.size,
            "signer_pubkey_hex": self.signer_pubkey_hex,
            "cached": self.cached,
            "verified": True,
        }


def verify_file_sha256(path: Path, expected_sha256: str, expected_size: Optional[int] = None) -> bool:
    """Stream-verify a local file's SHA-256 digest and optional exact byte length."""
    if not path.is_file():
        return False
    if expected_size is not None and path.stat().st_size != expected_size:
        return False
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest().lower() == expected_sha256.strip().lower()


def download_verified_release_bundle(
    manifest: SignedReleaseManifest,
    asset: SignedReleaseAsset,
    dest_dir: Path,
    *,
    stream_fn: Optional[Callable[[str], Sequence[bytes]]] = None,
    on_progress: Optional[Callable[[int, int], None]] = None,
    timeout: float = 120.0,
) -> VerifiedDownloadResult:
    """1-click bundle download with streaming SHA-256 verification before atomic commit."""
    if not manifest.signature_verified:
        raise ReleaseManifestError("Refusing to download asset from an unverified manifest")
    if asset not in manifest.assets:
        raise ReleaseManifestError(f"Asset {asset.name!r} is not bound to the verified manifest")
    validate_https_url(asset.url)

    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    final_path = dest_dir / asset.name

    # Reuse already-cached file ONLY if exact size + SHA-256 verify.
    if verify_file_sha256(final_path, asset.sha256, asset.size):
        if on_progress:
            on_progress(asset.size, asset.size)
        return VerifiedDownloadResult(
            asset_name=asset.name,
            destination=final_path,
            sha256=asset.sha256,
            size=asset.size,
            signer_pubkey_hex=manifest.signer_pubkey_hex,
            cached=True,
        )

    part_path = dest_dir / f".{asset.name}.part"
    hasher = hashlib.sha256()
    total_read = 0
    try:
        with part_path.open("wb") as out:
            if stream_fn is not None:
                for chunk in stream_fn(asset.url):
                    if not chunk:
                        continue
                    total_read += len(chunk)
                    if total_read > asset.size:
                        raise ReleaseManifestError(
                            f"Downloaded bundle exceeded manifest size ({total_read} > {asset.size})"
                        )
                    hasher.update(chunk)
                    out.write(chunk)
                    if on_progress:
                        on_progress(total_read, asset.size)
            else:
                req = urllib.request.Request(
                    asset.url,
                    headers={
                        "User-Agent": "DCENT-Toolbox/0.11.0",
                        "Accept-Encoding": "identity",
                        "Connection": "close",
                    },
                )
                ctx = ssl.create_default_context()
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                    if getattr(resp, "status", 200) != 200:
                        raise ReleaseManifestError(
                            f"Bundle download failed with HTTP {getattr(resp, 'status', '?')}"
                        )
                    while True:
                        chunk = resp.read(65536)
                        if not chunk:
                            break
                        total_read += len(chunk)
                        if total_read > asset.size:
                            raise ReleaseManifestError(
                                f"Downloaded bundle exceeded manifest size ({total_read} > {asset.size})"
                            )
                        hasher.update(chunk)
                        out.write(chunk)
                        if on_progress:
                            on_progress(total_read, asset.size)
            out.flush()
            os.fsync(out.fileno())

        actual_sha = hasher.hexdigest().lower()
        if total_read != asset.size:
            raise ReleaseManifestError(
                f"Downloaded bundle size mismatch for {asset.name}: got {total_read}, expected {asset.size}"
            )
        if actual_sha != asset.sha256.lower():
            raise ReleaseManifestError(
                f"SHA-256 mismatch for {asset.name}: got {actual_sha}, expected {asset.sha256}"
            )
        os.replace(part_path, final_path)
    except Exception:
        try:
            if part_path.exists():
                part_path.unlink()
        except OSError:
            pass
        raise

    return VerifiedDownloadResult(
        asset_name=asset.name,
        destination=final_path,
        sha256=actual_sha,
        size=total_read,
        signer_pubkey_hex=manifest.signer_pubkey_hex,
        cached=False,
    )


# ---------------------------------------------------------------------------
# Toolbox Self-Update Check (Desktop & CLI)
# ---------------------------------------------------------------------------

def detect_host_platform_target() -> str:
    """Return canonical 64-bit host platform target string."""
    if struct.calcsize("P") != 8:
        raise ReleaseManifestError("DCENT Toolbox self-update requires a 64-bit platform")
    mach = platform.machine().lower()
    mapping = {
        ("win32", "amd64"): "windows-x86_64",
        ("win32", "x86_64"): "windows-x86_64",
        ("darwin", "x86_64"): "macos-x86_64",
        ("darwin", "arm64"): "macos-arm64",
        ("linux", "x86_64"): "linux-x86_64",
        ("linux", "amd64"): "linux-x86_64",
        ("linux", "aarch64"): "linux-aarch64",
        ("linux", "arm64"): "linux-aarch64",
    }
    target = mapping.get((sys.platform, mach))
    if target is None:
        raise ReleaseManifestError(f"Unsupported host platform for self-update: {sys.platform}/{mach}")
    return target


@dataclass(frozen=True)
class SelfUpdateCheckResult:
    """Advisory self-update result backed by an Ed25519-verified manifest."""

    status: str                # "update_available" | "up_to_date" | "minimum_version_not_met" | "platform_unavailable"
    current_version: str
    latest_version: str
    platform_target: str
    channel: str
    signer_pubkey_hex: str
    asset: Optional[SignedReleaseAsset] = None
    automatic_install: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "current_version": self.current_version,
            "latest_version": self.latest_version,
            "platform_target": self.platform_target,
            "channel": self.channel,
            "signer_pubkey_hex": self.signer_pubkey_hex,
            "asset": self.asset.to_dict() if self.asset else None,
            "automatic_install": self.automatic_install,
        }


def check_toolbox_self_update(
    manifest: SignedReleaseManifest,
    current_version: str,
    *,
    platform_target: Optional[str] = None,
) -> SelfUpdateCheckResult:
    """Compare current Toolbox version against an Ed25519-verified release manifest."""
    if not manifest.signature_verified:
        raise ReleaseManifestError("Self-update check requires an Ed25519-verified manifest")
    target = platform_target or detect_host_platform_target()
    cur = parse_semver(current_version)
    latest = parse_semver(manifest.version)
    asset = manifest.find_asset(platform_target=target)

    if asset is None:
        status = "platform_unavailable"
    elif asset.minimum_version and cur < parse_semver(asset.minimum_version):
        status = "minimum_version_not_met"
    elif latest > cur:
        status = "update_available"
    else:
        status = "up_to_date"

    return SelfUpdateCheckResult(
        status=status,
        current_version=current_version,
        latest_version=manifest.version,
        platform_target=target,
        channel=manifest.channel,
        signer_pubkey_hex=manifest.signer_pubkey_hex,
        asset=asset if status == "update_available" else None,
        automatic_install=False,
    )
