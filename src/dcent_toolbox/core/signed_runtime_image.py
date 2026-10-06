# SPDX-License-Identifier: GPL-3.0-only
"""Pure signed runtime/actual ELF verification shared by Toolbox and release tools.

The caller supplies the independently trusted key and exact expected identity.
This module has no publication registry, signing, device or network authority.
"""
from __future__ import annotations

import hashlib
import json
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROFILE = "dcentos-runtime-image/v1"
MANIFEST = "etc/dcentos/runtime-image.json"
SIGNATURE = "etc/dcentos/runtime-image.sig"
DAEMON = "usr/local/bin/dcentrald"
SETTINGS_DEFAULT = "usr/share/dcentos/default-dcentrald.toml"
BUILD_PROFILE = b"dcentos-build-identity/v1".ljust(32, b"\0")
MAX_DAEMON = 256 * 1024 * 1024
MAX_SETTINGS = 1024 * 1024
FIELDS = {"manifest_profile", "board_target", "channel", "version", "daemon_sha256", "daemon_size"}
OPTIONAL_FIELDS = {"hardware_recipe", "settings_default_sha256"}
LIMITS = {DAEMON: MAX_DAEMON, MANIFEST: 4096, SIGNATURE: 64}


class ManifestError(ValueError):
    """The supplied bytes do not prove the expected signed runtime identity."""


def build_identity(data: bytes) -> dict:
    """Read one allocated, immutable identity section mapped by a PT_LOAD."""
    def cut(offset, size):
        if offset < 0 or size < 0 or offset + size > len(data):
            raise ManifestError("ELF offset outside executable")
        return data[offset:offset + size]

    if cut(0, 6) not in (b"\x7fELF\x01\x01", b"\x7fELF\x02\x01"):
        raise ManifestError("runtime daemon must be little-endian ELF32/ELF64")
    wide = data[4] == 2
    header = struct.unpack("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH", cut(16, 48 if wide else 36))
    kind, machine, _, _, phoff, shoff, _, _, phsize, phnum, shsize, shnum, shstr = header
    if kind not in (2, 3) or not 0 < phnum <= 4096 or not 0 < shnum <= 4096 or shstr >= shnum:
        raise ManifestError("unsupported ELF header/table counts")
    if phsize != (56 if wide else 32) or shsize != (64 if wide else 40):
        raise ManifestError("unsupported ELF table layout")
    sections = [struct.unpack("<IIQQQQIIQQ" if wide else "<IIIIIIIIII", cut(shoff + i * shsize, shsize)) for i in range(shnum)]
    string_section = sections[shstr]
    if string_section[5] > 65536:
        raise ManifestError("ELF section names exceed bound")
    names = cut(string_section[4], string_section[5])
    matches = []
    for section in sections:
        name = section[0]
        if name >= len(names) or b"\0" not in names[name:]:
            raise ManifestError("malformed ELF section name")
        if names[name:].split(b"\0", 1)[0] == b".dcent.runtime":
            matches.append(section)
    if len(matches) != 1:
        raise ManifestError("expected exactly one retained .dcent.runtime section")
    _, section_type, flags, address, offset, size, *_ = matches[0]
    if section_type != 1 or flags & 7 != 2 or size != 196:
        raise ManifestError("runtime identity must be immutable allocated inline bytes")
    mapped = False
    for i in range(phnum):
        program = struct.unpack("<IIQQQQQQ" if wide else "<IIIIIIII", cut(phoff + i * phsize, phsize))
        if wide:
            ptype, pflags, poffset, vaddr, _, filesz, memsz, _ = program
        else:
            ptype, poffset, vaddr, _, filesz, memsz, pflags, _ = program
        if ptype == 1 and pflags & 6 == 4 and filesz <= memsz and poffset <= offset and offset + size <= poffset + filesz and address == vaddr + offset - poffset:
            cut(poffset, filesz)
            mapped = True
    if not mapped:
        raise ManifestError("runtime identity is not bound to a read-only load segment")
    identity = cut(offset, size)
    length = identity[34]
    if identity[:32] != BUILD_PROFILE or identity[32] != 1 or identity[35] or not 0 < length <= 128 or any(identity[68 + length:]):
        raise ManifestError("malformed compiler runtime identity")
    if identity[33]:
        raise ManifestError(f"runtime is ineligible: lab/sim/recovery or missing/invalid compiled key (flags={identity[33]})")
    version = identity[68:68 + length]
    if any(byte < 0x21 or byte > 0x7e for byte in version):
        raise ManifestError("invalid compiled version")
    return {"version": version.decode("ascii"), "public_key": identity[36:68], "machine": machine}


def validate_hardware_recipe(board: str, recipe: str) -> None:
    if recipe not in ("board-default", "am2-s19j-xil25-loki"):
        raise ManifestError("unknown signed hardware recipe")
    if recipe == "am2-s19j-xil25-loki" and board != "am2-s19j":
        raise ManifestError("Xil25 Loki recipe requires exact am2-s19j board")


def manifest_document(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ManifestError(f"duplicate manifest field: {key}")
            result[key] = value
        return result
    if not 0 < len(raw) <= 4096:
        raise ManifestError("runtime manifest exceeds bounds")
    try:
        document = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ManifestError("invalid runtime manifest JSON") from error
    if not isinstance(document, dict) or not FIELDS <= set(document) or set(document) - FIELDS - OPTIONAL_FIELDS or document["manifest_profile"] != PROFILE:
        raise ManifestError("invalid runtime manifest profile/fields")
    for key in ("board_target", "channel", "version", "daemon_sha256"):
        if not isinstance(document[key], str) or not document[key] or len(document[key]) > 128 or any(ord(c) < 0x21 or ord(c) > 0x7e for c in document[key]):
            raise ManifestError(f"invalid manifest {key}")
    for key in ("daemon_sha256", "settings_default_sha256"):
        if key not in document:
            continue
        digest = document[key]
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            raise ManifestError("invalid " + ("daemon digest" if key == "daemon_sha256" else "settings default digest"))
    if type(document["daemon_size"]) is not int or not 0 < document["daemon_size"] <= MAX_DAEMON:
        raise ManifestError("invalid daemon size")
    if document["channel"] not in ("beta", "stable"):
        raise ManifestError("invalid runtime channel")
    validate_hardware_recipe(document["board_target"], document.get("hardware_recipe", "board-default"))
    return document


def settings_default_digest(content: bytes) -> str:
    """Only an explicit idle TOML default can be signed as reset material."""
    if not 0 < len(content) <= MAX_SETTINGS:
        raise ManifestError("settings default exceeds bounds")
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    try:
        document = tomllib.loads(content.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ManifestError("signed reset default must be valid UTF-8 TOML") from error
    mining = document.get("mining")
    if not isinstance(mining, dict) or mining.get("enabled") is not False:
        raise ManifestError("signed reset default must explicitly disable mining")
    return hashlib.sha256(content).hexdigest()


def required_files(manifest: bytes) -> dict[str, int]:
    limits = dict(LIMITS)
    if "settings_default_sha256" in manifest_document(manifest):
        limits[SETTINGS_DEFAULT] = MAX_SETTINGS
    return limits


def verify(daemon: bytes, manifest: bytes, signature: bytes, trusted_key: bytes,
           board: str, channel: str, version: str, hardware_recipe: str = None,
           *, settings_default: bytes = None) -> dict:
    document = manifest_document(manifest)
    if len(signature) != 64 or len(trusted_key) != 32:
        raise ManifestError("raw Ed25519 signature/key must be 64/32 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(signature, manifest)
    except (InvalidSignature, ValueError) as error:
        raise ManifestError("runtime Ed25519 signature verification failed") from error
    if (document["board_target"], document["channel"], document["version"]) != (board, channel, version):
        raise ManifestError("runtime manifest board/channel/version mismatch")
    if hardware_recipe is not None and document.get("hardware_recipe", "board-default") != hardware_recipe:
        raise ManifestError("runtime manifest hardware recipe mismatch")
    if len(daemon) != document["daemon_size"] or hashlib.sha256(daemon).hexdigest() != document["daemon_sha256"]:
        raise ManifestError("runtime daemon digest/size mismatch")
    identity = build_identity(daemon)
    expected_machine = 183 if board.startswith("am3-") and not board.startswith("am3-bb") else 40
    if identity["machine"] != expected_machine:
        raise ManifestError("daemon architecture does not match exact board target")
    if identity["version"] != version or identity["public_key"] != trusted_key:
        raise ManifestError("compiled daemon version/key mismatch")
    if "settings_default_sha256" in document:
        if settings_default is None or hashlib.sha256(settings_default).hexdigest() != document["settings_default_sha256"]:
            raise ManifestError("signed settings default digest mismatch")
        settings_default_digest(settings_default)
    return document


def verify_files(files: dict[str, bytes], trusted_key: bytes, board: str,
                 channel: str, version: str, hardware_recipe: str = None) -> dict:
    if MANIFEST not in files:
        raise ManifestError("runtime manifest missing")
    limits = required_files(files[MANIFEST])
    if set(files) != set(limits):
        raise ManifestError("exact signed runtime file set required")
    if any(not 0 < len(files[name]) <= maximum for name, maximum in limits.items()):
        raise ManifestError("runtime file exceeds bounds")
    return verify(files[DAEMON], files[MANIFEST], files[SIGNATURE], trusted_key,
                  board, channel, version, hardware_recipe,
                  settings_default=files.get(SETTINGS_DEFAULT))


def squashfs_files(raw: bytes) -> dict[str, bytes]:
    """Read the same bounded direct members as the release artifact exporter."""
    from .squashfs_files import SquashfsFiles
    if not 0 < len(raw) <= 256 * 1024 * 1024:
        raise ManifestError("runtime SquashFS exceeds bounds")
    filesystem = SquashfsFiles(raw)
    def read(name, maximum):
        inode = filesystem.find(name)
        if inode is None or inode.kind != 2 or (name != DAEMON and inode.nlink != 1):
            raise ManifestError("direct regular SquashFS runtime member required: " + name)
        return filesystem.read_inode(inode, maximum)
    manifest = read(MANIFEST, LIMITS[MANIFEST])
    return {name: manifest if name == MANIFEST else read(name, maximum)
            for name, maximum in required_files(manifest).items()}
