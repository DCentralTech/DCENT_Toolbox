# SPDX-License-Identifier: GPL-3.0-only
"""Pure signed runtime/actual ELF verification shared by Toolbox and release tools.

The caller supplies the independently trusted key and exact expected identity.
This module has no publication registry, signing, device or network authority.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

try:
    from .b6_signed_profile import TRIAL_CHANNELS, check_profile
except ImportError:
    TRIAL_CHANNELS = frozenset()

    def check_profile(_board: str, _profile: object) -> None:
        raise ValueError("b6_signed_profile module unavailable; cannot admit B6 trial profile")


PROFILE_A7 = "dcentos-runtime-image/v2"
FIRST_BOOT_CONFIG = "etc/dcentrald.toml"
XIL_CONFIG = "etc/dcentrald/xil_override.toml"


def first_boot_path(document):
    return (XIL_CONFIG if document.get("board_target") == "am2-s19j"
            and document.get("hardware_recipe") == "am2-s19j-xil25-loki"
            and "native_sd_profile_sha256" not in document else FIRST_BOOT_CONFIG)

PROFILE = "dcentos-runtime-image/v1"
MANIFEST = "etc/dcentos/runtime-image.json"
SIGNATURE = "etc/dcentos/runtime-image.sig"
DAEMON = "usr/local/bin/dcentrald"
SETTINGS_DEFAULT = "usr/share/dcentos/default-dcentrald.toml"
NATIVE_SD_PROFILE = "etc/dcentos/native-zynq-sd.json"
MAX_NATIVE_SD_PROFILE = 16384
BUILD_PROFILE = b"dcentos-build-identity/v1".ljust(32, b"\0")
# S22-1 (ADV-OTA-1 producer close): flags bit 5 (0x20) marks the OTA pin as
# the bounded rotation list "current,previous" (the A2 try-list shape). The
# 32-byte key in the identity is the CURRENT (first) key; the full list rides
# the compile-time env the daemon splits at runtime. A rotation release is
# packaging-eligible: admission keeps comparing the stored key against the
# trusted CURRENT key exactly as before. Every other flag bit still refuses.
OTA_ROTATION_LIST_FLAG = 0x20
MAX_DAEMON = 256 * 1024 * 1024
MAX_SETTINGS = 1024 * 1024
FIELDS = {"manifest_profile", "board_target", "channel", "version", "daemon_sha256", "daemon_size"}
OPTIONAL_FIELDS = {"hardware_recipe", "settings_default_sha256", "native_sd_profile_sha256"}
LIMITS = {DAEMON: MAX_DAEMON, MANIFEST: 4096, SIGNATURE: 64}


class ManifestError(ValueError):
    """The supplied bytes do not prove the expected signed runtime identity."""


def _immutable_elf_section(data: bytes, section_name: bytes, expected_size: int) -> tuple[int, bytes]:
    """Read one exact allocated read-only section mapped by a PT_LOAD."""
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
        if names[name:].split(b"\0", 1)[0] == section_name:
            matches.append(section)
    if len(matches) != 1:
        raise ManifestError("expected exactly one retained ELF contract section")
    _, section_type, flags, address, offset, size, *_ = matches[0]
    if section_type != 1 or flags & 7 != 2 or size != expected_size:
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
    return machine, cut(offset, size)


def require_native_sd_idle_capability(data: bytes) -> None:
    """Require the compiled declaration of the exact signed native-idle ABI.

    This is packaging compatibility, never execution or electrical proof. The
    artifact hash/signature separately binds the whole selected executable.
    """
    expected = b"dcentos-native-s19j-sd-idle/v1\0"
    _, observed = _immutable_elf_section(data, b".dcent.sd_idle", len(expected))
    if observed != expected:
        raise ManifestError("unsupported native S19j SD idle runtime contract")


def build_identity(data: bytes) -> dict:
    """Read the unchanged v1 runtime version/key identity."""
    machine, identity = _immutable_elf_section(data, b".dcent.runtime", 196)
    length = identity[34]
    if identity[:32] != BUILD_PROFILE or identity[32] != 1 or identity[35] or not 0 < length <= 128 or any(identity[68 + length:]):
        raise ManifestError("malformed compiler runtime identity")
    flags = identity[33]
    if flags & ~OTA_ROTATION_LIST_FLAG:
        raise ManifestError(f"runtime is ineligible: lab/sim/recovery or missing/invalid compiled key (flags={flags})")
    version = identity[68:68 + length]
    if any(byte < 0x21 or byte > 0x7e for byte in version):
        raise ManifestError("invalid compiled version")
    return {"version": version.decode("ascii"), "public_key": identity[36:68], "machine": machine,
            "ota_rotation_list": bool(flags & OTA_ROTATION_LIST_FLAG)}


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
    if not isinstance(document, dict):
        raise ManifestError("invalid runtime manifest profile/fields")
    profile = document.get("manifest_profile")
    required = FIELDS
    optional = OPTIONAL_FIELDS
    if profile == PROFILE_A7:
        required = required | {"first_boot_config_sha256", "settings_default_sha256"}
        optional = optional | {"b6_mining"}
    if profile not in (PROFILE, PROFILE_A7) or not required <= set(document) or set(document) - required - optional:
        raise ManifestError("invalid runtime manifest profile/fields")
    for key in ("board_target", "channel", "version", "daemon_sha256"):
        if not isinstance(document[key], str) or not document[key] or len(document[key]) > 128 or any(ord(c) < 0x21 or ord(c) > 0x7e for c in document[key]):
            raise ManifestError(f"invalid manifest {key}")
    if profile == PROFILE and document["version"].split("+", 1)[0].split("-", 1)[0] == "0.11.0":
        raise ManifestError("0.11.0 requires both A7 configuration bindings")
    for key in ("daemon_sha256", "settings_default_sha256", "native_sd_profile_sha256", "first_boot_config_sha256"):
        if key not in document:
            continue
        digest = document[key]
        if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
            label = {"daemon_sha256": "daemon digest", "settings_default_sha256": "settings default digest",
                     "first_boot_config_sha256": "first boot config digest",
                     "native_sd_profile_sha256": "native SD profile digest"}[key]
            raise ManifestError("invalid " + label)
    if type(document["daemon_size"]) is not int or not 0 < document["daemon_size"] <= MAX_DAEMON:
        raise ManifestError("invalid daemon size")
    if "b6_mining" in document:
        try:
            check_profile(document["board_target"], document["b6_mining"])
        except ValueError as error:
            raise ManifestError(str(error)) from error
    trial = profile == PROFILE_A7 and "b6_mining" in document and document["channel"] in TRIAL_CHANNELS
    if not trial and document["channel"] not in ("beta", "stable"):
        raise ManifestError("invalid runtime channel")
    validate_hardware_recipe(document["board_target"], document.get("hardware_recipe", "board-default"))
    if "native_sd_profile_sha256" in document and (
            document["board_target"] != "am2-s19j"
            or document.get("hardware_recipe", "board-default") != "board-default"):
        raise ManifestError("signed native SD profile requires exact S19j board-default composition")
    return document


def a7_config_digest(content: bytes, *, require_disconnect_off=True) -> str:
    """Check the immutable A7 starter or reset configuration before binding its bytes."""
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib
    if not 0 < len(content) <= MAX_SETTINGS:
        raise ManifestError("A7 config exceeds bounds")
    try:
        data = tomllib.loads(content.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ManifestError("invalid A7 TOML") from error
    mining, pool, thermal = (data.get(k) for k in ("mining", "pool", "thermal"))
    if not isinstance(mining, dict) or mining.get("enabled") is not True:
        raise ManifestError("A7 config must explicitly enable mining")
    if (not isinstance(pool, dict) or pool.get("url") != "" or pool.get("worker") != ""
            or pool.get("sv2_url", "") != "" or "failover1" in pool or "failover2" in pool):
        raise ManifestError("A7 config requires an empty owner pool")
    argument = pool.get("password", "")
    difficulty = isinstance(argument, str) and re.fullmatch(r"d=[0-9]{1,12}", argument)
    if ((argument not in ("", "x") and (require_disconnect_off or not difficulty))
            or pool.get("routing_mode", "failover") != "failover"
            or pool.get("smart_failover_enabled", False) is not False
            or pool.get("smart_failover_drive", False) is not False
            or mining.get("passthrough", False) is not False):
        raise ManifestError("A7 config contains an alternate mining or pool route")
    # Dcentrald defaults this option to true when the declaration is absent.
    on_disconnect = data.get("hash_on_disconnect")
    if require_disconnect_off and (not isinstance(on_disconnect, dict) or on_disconnect.get("enabled") is not False):
        raise ManifestError("A7 config must explicitly disable hash_on_disconnect")
    if data.get("datum", {}) != {}:
        raise ManifestError("A7 config contains a DATUM endpoint")
    for section in ("donation", "job_declaration"):
        table = data.get(section, {})
        if not isinstance(table, dict) or table.get("enabled", False) is not False:
            raise ManifestError("A7 config enables alternative work")
    mode = data.get("mode", {})
    home = mode.get("home", {}) if isinstance(mode, dict) else None
    override = home.get("pool", {}) if isinstance(home, dict) else None
    if not isinstance(override, dict) or any(override.get(k, "") != "" for k in ("url", "worker", "sv2_url")):
        raise ManifestError("A7 config contains a home pool override")
    if override.get("password", "") not in ("", "x"):
        raise ManifestError("A7 config contains a home pool override")
    fan = thermal.get("fan_max_pwm") if isinstance(thermal, dict) else None
    if type(fan) not in (int, float) or not 0 <= fan <= 30:
        raise ManifestError("A7 home fan PWM cap differs")
    return hashlib.sha256(content).hexdigest()


def expected_machine(board: str, profile=None) -> int:
    if profile is not None:
        check_profile(board, profile)
        return {"AML": 183, "CV1835": 183, "Zynq": 40}[profile["controller"]]
    return 183 if board.startswith("am3-") and not board.startswith("am3-bb") else 40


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
    document = manifest_document(manifest)
    if "first_boot_config_sha256" in document:
        limits[first_boot_path(document)] = MAX_SETTINGS
    if "settings_default_sha256" in document:
        limits[SETTINGS_DEFAULT] = MAX_SETTINGS
    if "native_sd_profile_sha256" in document:
        limits[NATIVE_SD_PROFILE] = MAX_NATIVE_SD_PROFILE
    return limits


def verify(daemon: bytes, manifest: bytes, signature: bytes, trusted_key: bytes,
           board: str, channel: str, version: str, hardware_recipe: str = None,
           *, settings_default: bytes = None, native_sd_profile: bytes = None, first_boot_config: bytes = None) -> dict:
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
    if identity["machine"] != expected_machine(board, document.get("b6_mining")):
        raise ManifestError("daemon architecture does not match exact board target")
    if identity["version"] != version or identity["public_key"] != trusted_key:
        raise ManifestError("compiled daemon version/key mismatch")
    if "settings_default_sha256" in document:
        if settings_default is None or hashlib.sha256(settings_default).hexdigest() != document["settings_default_sha256"]:
            raise ManifestError("signed settings default digest mismatch")
        if document["manifest_profile"] == PROFILE_A7:
            if settings_default != first_boot_config:
                raise ManifestError("reset bytes differ from the effective startup template")
            if first_boot_path(document) == XIL_CONFIG:
                import tomllib
                psu = tomllib.loads(first_boot_config.decode()).get("power", {}).get("psu_override", {})
                if psu.get("enabled") is not True or psu.get("model") != "APW3" or psu.get("voltage_v") != 12.8:
                    raise ManifestError("persistent XIL requires its 12.8 V APW3 override")
            a7_config_digest(settings_default, require_disconnect_off="b6_mining" in document)
        else:
            settings_default_digest(settings_default)
    if "first_boot_config_sha256" in document:
        if first_boot_config is None or a7_config_digest(first_boot_config, require_disconnect_off="b6_mining" in document) != document["first_boot_config_sha256"]:
            raise ManifestError("signed first boot config digest mismatch")
    if "native_sd_profile_sha256" in document:
        require_native_sd_idle_capability(daemon)
        if (native_sd_profile is None or not 0 < len(native_sd_profile) <= MAX_NATIVE_SD_PROFILE
                or hashlib.sha256(native_sd_profile).hexdigest() != document["native_sd_profile_sha256"]):
            raise ManifestError("signed native SD profile digest mismatch")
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
                  settings_default=files.get(SETTINGS_DEFAULT), first_boot_config=files.get(first_boot_path(manifest_document(files[MANIFEST]))),
                  native_sd_profile=files.get(NATIVE_SD_PROFILE))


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
