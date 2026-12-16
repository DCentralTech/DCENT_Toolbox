# SPDX-License-Identifier: GPL-3.0-only
"""Deterministic CV userspace trial package. Caller supplies external public trust.

The nonce, thermal and cutoff qualifications belong to the executable. This
module checks package bytes only and has no authority to install or start them.
"""
from __future__ import annotations

import hashlib
import io
import json
import tarfile
from dataclasses import asdict, dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .cv1835_service_route import TrialIdentity, require_matching_identity
from .cv1835_service_products import CHANNELS, PRODUCT_ORIGINS
from .signed_runtime_image import MAX_DAEMON, build_identity


DAEMON = "usr/sbin/dcentrald"
ENTRY = "usr/libexec/dcent/cv1835-entry"
DEFAULTS = "etc/dcentrald.toml"
MANIFEST = "etc/dcentos/runtime-image.json"
SIGNATURE = "etc/dcentos/runtime-image.sig"
_LIMITS = {DAEMON: MAX_DAEMON, ENTRY: 4096, DEFAULTS: 4096, MANIFEST: 4096, SIGNATURE: 64}
MAX_SERVICE_ARCHIVE = sum(_LIMITS.values()) + 20480


def pinned_compiled_authority(daemon: bytes) -> bytes:
    from .install_package import get_pinned_release_pubkey_hexes, is_placeholder_release_pubkey

    key = build_identity(daemon)["public_key"]
    if is_placeholder_release_pubkey(key.hex()) or key.hex() not in get_pinned_release_pubkey_hexes():
        raise ValueError("compiled authority is outside release trust")
    return key


def check_defaults(raw: bytes) -> None:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    config = tomllib.loads(raw.decode("utf-8"))
    expected = {
        "pool": {"url": "", "protocol": "sv1"}, "mining": {"enabled": True},
        "autotuner": {"enabled": False}, "thermal": {"fan_max_pwm": 30},
        "mode": {"active": "home"}, "watchdog": {"enabled": True},
        "hash_on_disconnect": {"enabled": False}, "donation": {"enabled": False},
    }
    # JSON distinguishes TOML integers from booleans even though True == 1.
    if json.dumps(config, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise ValueError("CV trial defaults differ from the pool and thermal contract")


@dataclass(frozen=True)
class ServicePayload:
    identity: TrialIdentity
    channel: str
    daemon: bytes
    entry: bytes
    defaults: bytes

    def manifest(self) -> bytes:
        require_matching_identity(self.identity, self.identity)
        if PRODUCT_ORIGINS.get(self.identity.board_target) != self.identity.starting_firmware:
            raise ValueError("unregistered CV product and starting firmware")
        if self.channel not in CHANNELS:
            raise ValueError("invalid CV preview channel")
        if not (0 < len(self.daemon) <= MAX_DAEMON and 0 < len(self.entry) <= _LIMITS[ENTRY]
                and 0 < len(self.defaults) <= _LIMITS[DEFAULTS]):
            raise ValueError("CV service payload exceeds size bounds")
        check_defaults(self.defaults)
        build = build_identity(self.daemon)
        if self.daemon[:6] != b"\x7fELF\x02\x01" or build["machine"] != 183 or build["version"] != "0.11.0":
            raise ValueError("expected an AArch64 0.11.0 release-profile executable")
        document = {
            "manifest_profile": "dcentos-cv-service/v1", "identity": asdict(self.identity),
            "channel": self.channel, "version": build["version"], "route": "competitor_migration",
            "members": {name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
                        for name, data in ((DAEMON, self.daemon), (ENTRY, self.entry), (DEFAULTS, self.defaults))},
        }
        return (json.dumps(document, separators=(",", ":"), sort_keys=True) + "\n").encode()

    def pack(self, signature: bytes, trusted_public_key: bytes) -> bytes:
        manifest = self.manifest()
        if build_identity(self.daemon)["public_key"] != trusted_public_key:
            raise ValueError("CV executable compiled trust mismatch")
        try:
            Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(signature, manifest)
        except (ValueError, InvalidSignature) as error:
            raise ValueError("CV service signature rejected") from error
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:", format=tarfile.USTAR_FORMAT) as archive:
            for name, data in ((DAEMON, self.daemon), (ENTRY, self.entry), (DEFAULTS, self.defaults),
                               (MANIFEST, manifest), (SIGNATURE, signature)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                info.mode = 0o755 if name in (DAEMON, ENTRY) else 0o644
                archive.addfile(info, io.BytesIO(data))
        return output.getvalue()


def verify_trial_archive(raw: bytes, observed: TrialIdentity, channel: str,
                         trusted_public_key: bytes | None = None) -> ServicePayload:
    """Read the five ordinary members in memory. Verify before any extraction."""
    if len(raw) > MAX_SERVICE_ARCHIVE:
        raise ValueError("oversized CV service archive")
    members = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            if (member.name not in _LIMITS or member.name in members or member.type != tarfile.REGTYPE
                    or not 0 < member.size <= _LIMITS[member.name]):
                raise ValueError("invalid CV service member")
            members[member.name] = archive.extractfile(member).read(member.size)
    if members.keys() != _LIMITS.keys():
        raise ValueError("missing CV service member")
    # Reconstruct from independently expected identity and exact installed bytes.
    # Byte equality enforces closed JSON schema, archive order, modes and EOF.
    payload = ServicePayload(observed, channel, members[DAEMON], members[ENTRY], members[DEFAULTS])
    if members[MANIFEST] != payload.manifest():
        raise ValueError("CV manifest differs from observed identity, channel or payload")
    key = pinned_compiled_authority(payload.daemon)
    if trusted_public_key is not None and trusted_public_key != key:
        raise ValueError("CV release trust differs from caller pin")
    if payload.pack(members[SIGNATURE], key) != raw:
        raise ValueError("CV archive differs from canonical signed member layout")
    return payload
