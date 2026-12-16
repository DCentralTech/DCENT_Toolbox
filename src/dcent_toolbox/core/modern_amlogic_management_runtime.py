# SPDX-License-Identifier: GPL-3.0-only
"""Inspect a signed S21 management base with packaged, ordinary-file readers.

The separate 128 MiB profile and its original whole-image signature remain
unchanged. The caller supplies the publisher public key independently. This
consumer does not rebuild a guard, execute firmware, locate donor files or
admit an installation. Its module CLI only reads explicit regular files.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import classic_aml_candidate as archive
from . import modern_amlogic_management_fat as fat
from . import modern_amlogic_management_profile as protocol
from . import modern_amlogic_management_sd as storage
from . import signed_runtime_image as signed
from .native_sd_image import _open_regular, _regular
from .uboot_legacy_image import UbootLegacyLimits, parse_uboot_legacy_image

PROFILE_PATH = "etc/dcentos/modern-s21-management-sd.json"
OPERATOR_PATH = "etc/dcentos/management-authorized-key.pub"
ROLE_PATHS = {"daemon": signed.DAEMON, "init": "sbin/init",
              "discovery": "usr/bin/dcentos-discovery", "dashboard": "root/web/static/index.html"}
ROLE_LIMITS = {"daemon": 32 * 1024**2, "init": 1024**2,
               "discovery": 4 * 1024**2, "dashboard": 4 * 1024**2}
MANAGEMENT_FIELD = "software_management_profile_sha256"
CAPABILITY = b"dcentos-software-management-s21/v1\0"
BOOT_REPORT = "DCENT-S21-MANAGEMENT.json"
BOOT_SCHEMA = "dcentos.private-modern-S21-management-media/v1"


def _need(value, message):
    if not value:
        raise ValueError("S21 management inspection: " + message)


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _document(raw, maximum, *, canonical=False):
    _need(type(raw) is bytes and 0 < len(raw) <= maximum, "JSON extent exceeds bound")
    try:
        value = json.loads(raw, object_pairs_hook=protocol.unique)
        _need(type(value) is dict, "JSON object required")
        _need(not canonical or protocol.canonical(value) == raw, "noncanonical format document")
        return value
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ValueError("S21 management inspection: invalid or ambiguous JSON document") from error


def _runtime_manifest(raw, signature, trusted_key, version, channel):
    """Verify original bytes before decoding the S21-only manifest extension."""
    _need(type(raw) is bytes and 0 < len(raw) <= 4096
          and type(signature) is bytes and len(signature) == 64
          and type(trusted_key) is bytes and len(trusted_key) == 32,
          "bounded original runtime manifest/signature/key required")
    try:
        Ed25519PublicKey.from_public_bytes(trusted_key).verify(signature, raw)
    except InvalidSignature as error:
        raise ValueError("S21 management inspection: original runtime publisher signature differs") from error
    document = _document(raw, 4096)
    digest = document.get(MANAGEMENT_FIELD)
    _need(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest),
          "exact signed management profile digest required")
    # Shared code owns its existing field/identity rules. No altered message
    # is passed to a signature verifier: the original message was verified
    # above, and only this S21-specific consumer understands the extension.
    ordinary = {name: value for name, value in document.items() if name != MANAGEMENT_FIELD}
    signed.manifest_document(protocol.canonical(ordinary))
    _need((document["board_target"], document["channel"]) == (protocol.TARGET, channel)
          and (version is None or document["version"] == version)
          and document.get("hardware_recipe", "board-default") == "board-default",
          "expected exact board/version/channel/recipe differs")
    return document


def _entries(root):
    image = parse_uboot_legacy_image(root, limits=UbootLegacyLimits(
        max_total_bytes=32 * 1024**2, max_payload_bytes=32 * 1024**2 - 64))
    _need((image.os_id, image.architecture_id, image.image_type_id, image.compression_id,
           image.load_address, image.entry_address) == (5, 22, 3, 1, 0, 0),
          "exact AArch64 gzip ramdisk envelope required")
    decoded = archive.gunzip(image.payload, 96 * 1024**2)
    entries = {}
    for path, row in archive.cpio_entries(decoded).items():
        path = path[2:] if path.startswith("./") else path
        if path in ("", "."):
            continue
        _need(path not in entries and not path.startswith("/")
              and all(part not in ("", ".", "..") for part in path.split("/")),
              "aliased or unsafe normalized CPIO path")
        entries[path] = row
    return entries


def verify_runtime(root: bytes, trusted_key: bytes, *, version: str | None, channel: str) -> dict:
    """Verify actual ramdisk files, not their surrounding producer attestations.

    Callers inspecting a base must authenticate its whole image before root
    parsing. This function additionally checks the original runtime signature,
    compiled immutable identity/capability and profile-bound actual role bytes.
    """
    entries = _entries(root)

    def regular(path, maximum):
        _need(path in entries, "required root member absent: " + path)
        fields, body = entries[path]
        _need(stat.S_ISREG(fields[1]) and fields[2:5] == [0, 0, 1]
              and 0 < len(body) <= maximum, "bounded owned regular root member required: " + path)
        return body

    manifest_raw = regular(signed.MANIFEST, 4096)
    manifest = _runtime_manifest(manifest_raw, regular(signed.SIGNATURE, 64), trusted_key, version, channel)
    role_files = {name: regular(path, ROLE_LIMITS[name]) for name, path in ROLE_PATHS.items()}
    daemon = role_files["daemon"]
    _need(_pin(daemon) == {"bytes": manifest["daemon_size"], "sha256": manifest["daemon_sha256"]},
          "actual daemon size/digest differs from signed runtime")
    identity = signed.build_identity(daemon)
    _need(identity["machine"] == 183 and identity["version"] == manifest["version"]
          and identity["public_key"] == trusted_key, "compiled AArch64 version/key differs")
    machine, capability = signed._immutable_elf_section(daemon, b".dcent.mgmt", len(CAPABILITY))
    _need(machine == 183 and capability == CAPABILITY, "immutable management entry declaration differs")
    if "settings_default_sha256" in manifest:
        default = regular(signed.SETTINGS_DEFAULT, signed.MAX_SETTINGS)
        _need(signed.settings_default_digest(default) == manifest["settings_default_sha256"],
              "signed idle settings default differs")
    profile_raw = regular(PROFILE_PATH, 16384)
    _need(_pin(profile_raw)["sha256"] == manifest[MANAGEMENT_FIELD], "signed profile digest differs")
    document = _document(profile_raw, 16384)
    _need(type(document.get("release")) is dict, "profile release object required")
    release = {"source_commit": document["release"].get("source_commit"),
               **{name: _pin(body) for name, body in role_files.items()}}
    operator = regular(OPERATOR_PATH, 1024)
    profile = protocol.parse_profile(profile_raw, operator, release)
    return {"manifest": manifest, "manifest_bytes": _pin(manifest_raw), "profile": profile,
            "profile_bytes": _pin(profile_raw), "actual_roles": {name: _pin(body) for name, body in role_files.items()},
            "original_runtime_signature_verified": True,
            "compiled_key_version_architecture_verified": True,
            "immutable_management_entry_declaration_verified": True,
            "operator_public_key_bound_to_profile": True,
            "operator_private_key_possession_proven": False,
            "source_commit_is_inventory_not_source_build_attestation": True,
            "original_init_or_helper_source_policy_verified": False,
            "hardware_authority": "none"}


def _verify_boot_members(files, trusted_key, *, version, channel):
    """Verify the BOOT member inventory and the nested runtime signature."""
    _need(BOOT_REPORT in files, "management BOOT report absent")
    report = _document(files[BOOT_REPORT], 65536, canonical=True)
    _need((report.get("schema"), report.get("board_target")) == (BOOT_SCHEMA, protocol.TARGET),
          "exact S21 media format required")
    directory = report.get("copy_directory")
    _need(type(directory) is str and re.fullmatch("/dcentos/s21-management/[0-9a-f]{64}", directory),
          "content-bound BOOT directory differs")
    prefix = directory[1:] + "/"
    expected = {prefix + name for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot.cmd", "boot.scr")}
    expected.update(("aml_autoscript", "DCENT-CONSOLE.cmd"))
    _need(type(report.get("files")) is dict and set(report["files"]) == expected
          and set(files) == expected | {BOOT_REPORT}, "exact BOOT file census differs")
    _need(all(report["files"][name] == _pin(files[name]) for name in expected), "actual BOOT member digest differs")
    root = files[prefix + "ramdisk.uimage"]
    runtime = verify_runtime(root, trusted_key, version=version, channel=channel)
    profile = runtime["profile"]
    _need(_pin(files[prefix + "Image"]) == profile["boot_inputs"]["kernel"], "included exact S21 kernel differs")
    identity = hashlib.sha256(root + files[prefix + "Image"] + files[prefix + "final.dtb"]).hexdigest()
    _need(directory == "/dcentos/s21-management/" + identity, "content directory does not bind actual payloads")
    _need(report.get("profile") == runtime["profile_bytes"]
          and report.get("authenticated_manifest_sha256") == runtime["manifest_bytes"]["sha256"]
          and report.get("runtime_manifest") == runtime["manifest"]
          and report.get("data_uuid") == profile["data"]["uuid"], "BOOT report/runtime/profile identity join differs")
    return runtime


def inspect_base(raw: bytes, signature: bytes, trusted_key: bytes, *, version: str | None, channel: str = "beta") -> dict:
    """Read one original signed 128 MiB base, with no artifact materialization."""
    files, filesystem = fat.read_signed_base(raw, signature, trusted_key)
    runtime = _verify_boot_members(files, trusted_key, version=version, channel=channel)
    pristine = storage.inspect_data(raw[storage.DATA_OFFSET:], runtime["profile"])
    return {"schema": "dcentos.modern-S21-management-base-inspection/v1",
            "board_target": protocol.TARGET, "version": runtime["manifest"]["version"], "channel": channel,
            "image": filesystem["image"], "boot_partition": filesystem["boot_partition"],
            "files": filesystem["files"], "runtime": runtime, "pristine_data": pristine,
            "publisher_whole_image_signature_verified": True,
            "explicit_external_publisher_key_sha256": hashlib.sha256(trusted_key).hexdigest(),
            "boot_file_bytes_and_runtime_profile_verified": True,
            "guard_recompiled_or_semantics_verified": False, "resident_boot_admitted": False,
            "physical_boot_verified": False, "persistent_install_performed": False,
            "hardware_authority": "none", "device_contact": "none", "network_contact": "none"}


def _read_file(path, maximum):
    path = Path(path).absolute()
    _need(path == path.resolve(strict=True), "direct canonical ordinary-file inputs required")
    selected = _regular(path, maximum)
    with _open_regular(path, selected) as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    current = _regular(path, maximum)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    # Keep lstat-to-lstat and fstat-to-fstat comparisons separate: their ctime
    # meanings can differ on Windows, as in the existing native image reader.
    _need(len(raw) == opened.st_size and len(raw) <= maximum
          and all(getattr(opened, field) == getattr(after, field)
                  and getattr(selected, field) == getattr(current, field) for field in fields),
          "ordinary input changed while reading")
    return raw


def _publisher_key(raw):
    if len(raw) == 32:
        return raw
    try:
        key = serialization.load_pem_public_key(raw)
        _need(isinstance(key, Ed25519PublicKey), "Ed25519 publisher public key required")
        return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    except (ValueError, TypeError) as error:
        raise ValueError("S21 management inspection: raw32 or PEM Ed25519 publisher public key required") from error


def inspect_base_files(image, signature, trusted_key, *, version, channel="beta"):
    """Inspect a signed base using bounded ordinary input files."""
    return inspect_base(_read_file(image, protocol.IMAGE_BYTES), _read_file(signature, 64),
                        trusted_key, version=version, channel=channel)


def register_inspect(commands):
    inspect = commands.add_parser("inspect", help="Verify an original signed base; no card is written")
    inspect.add_argument("--image", required=True)
    inspect.add_argument("--signature", required=True, help="Original full-image raw64 Ed25519 signature")
    inspect.add_argument("--trusted-publisher-key", required=True, help="Independent trusted raw32 or PEM public key")
    inspect.add_argument("--release-version", required=True)
    inspect.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
    inspect.set_defaults(func=run_inspect)


def run_inspect(args):
    try:
        key = _publisher_key(_read_file(args.trusted_publisher_key, 4096))
        report = inspect_base_files(args.image, args.signature, key,
                                    version=args.release_version, channel=args.release_channel)
    except (OSError, ValueError, RecursionError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    register_inspect(parser.add_subparsers(dest="operation", required=True))
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
