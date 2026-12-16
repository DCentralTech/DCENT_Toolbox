# SPDX-License-Identifier: GPL-3.0-only
"""Plan and prepare a separate signed S21 BOOT refresh as ordinary files.

The original full bases and their signatures remain immutable. Operator data
are independently checked and preserved, without publisher authentication.
Inspection/planning are portable; publication reuses Toolbox's Linux anchored
file backend. No signing, device, mount, transport or firmware executor exists.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from . import current_sd_copy as ordinary
from . import modern_amlogic_management_fat as fat
from . import modern_amlogic_management_profile as protocol
from . import modern_amlogic_management_runtime as runtime
from . import modern_amlogic_management_sd as storage
from .retained_native_sd_data import RetainedNativeData

IMAGE = "management-refresh.img"
RECEIPT = "management-refresh.readback.json"
SCHEMA = "dcentos.modern-S21-management-file-refresh/v1"
SOURCE_LIMITS = {"current_image": protocol.IMAGE_BYTES, "current_base": protocol.IMAGE_BYTES,
                 "current_signature": 64, "replacement_base": protocol.IMAGE_BYTES,
                 "replacement_signature": 64, "trusted_publisher_key": 4096}


class RefreshError(ordinary.CopyError):
    """Preparation failed; any owned partial output remains available."""


def _need(value, message):
    if not value:
        raise ValueError("S21 ordinary refresh: " + message)


def _pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def retained_data(raw: bytes, profile: dict) -> dict:
    """Validate the complete used filesystem and exact persisted operator key."""
    _need(type(raw) is bytes and len(raw) == protocol.DATA_BYTES, "complete used data required")
    protocol.superblock_identity(raw[1024:2048], profile)
    normalized = raw[:1144] + b"DCENT_SD_DATA".ljust(16, b"\0") + raw[1160:]
    filesystem = RetainedNativeData(normalized, profile["data"]["uuid"])
    inspected = filesystem.inspect()
    key = inspected["inventory"].get(b"dcent/operator-authorized-key.pub".hex())
    _need(key is not None and (key["kind"], key["mode"], key["uid"], key["gid"], key["nlink"])
          == (stat.S_IFREG, 0o600, 0, 0, 1), "owned persisted operator public key required")
    public = filesystem.content(key["inode"])[1]
    _need(protocol.public_key(public) == profile["operator_public_key"],
          "persisted operator public key differs from signed profile")
    return {**_pin(raw), "uuid": profile["data"]["uuid"], "label": protocol.DATA_LABEL,
            "namespace_and_allocations_verified": inspected["namespace_and_allocations_verified"],
            "entries": inspected["entries"], "allocated_inodes": inspected["allocated_inodes"],
            "allocated_blocks": inspected["allocated_blocks"],
            "normalization": "only verified 16-byte superblock label",
            "operator_public_key_bound_to_signed_profile": True,
            "publisher_authenticated": False, "physical_snapshot_consistency_witness": False}


def _inspect_bound_data(image: bytes, base: bytes, profile: dict) -> dict:
    _need(type(image) is bytes and len(image) == protocol.IMAGE_BYTES
          and memoryview(image)[:storage.DATA_OFFSET] == memoryview(base)[:storage.DATA_OFFSET],
          "used MBR/gap/BOOT differs from authenticated original base")
    return retained_data(image[storage.DATA_OFFSET:], profile)


def _configured_report(configured, signed_base, signed_base_proof, signed):
    """Verify configured bytes against an already authenticated base."""
    data = _inspect_bound_data(configured, signed_base, signed["runtime"]["profile"])
    return {
        "schema": "dcentos.modern-S21-configured-management-image-inspection/v1",
        "board_target": protocol.TARGET,
        "version": signed["version"],
        "channel": signed["channel"],
        "image": _pin(configured),
        "signed_base": signed["image"],
        "signed_base_detached_signature": _pin(signed_base_proof),
        "signed_base_whole_image_signature_verified": True,
        "boot_partition": signed["boot_partition"],
        "immutable_region_byte_identical_to_signed_base": True,
        "explicit_external_publisher_key_sha256": signed["explicit_external_publisher_key_sha256"],
        "boot_file_bytes_and_runtime_profile_verified": True,
        "operator_data": data,
        "publisher_whole_image_signature_verified": False,
        "physical_boot_verified": False,
        "persistent_install_performed": False,
        "hardware_authority": "none",
        "device_contact": "none",
        "network_contact": "none",
    }


def inspect_configured_files(image, base, signature, trusted_key, *, version=None, channel="beta"):
    """Verify an ordinary used card against the authentic base of its current BOOT."""
    signed_base = runtime._read_file(base, protocol.IMAGE_BYTES)
    signed_base_proof = runtime._read_file(signature, 64)
    signed = runtime.inspect_base(signed_base, signed_base_proof, trusted_key,
                                  version=version, channel=channel)
    configured = runtime._read_file(image, protocol.IMAGE_BYTES)
    result = _configured_report(configured, signed_base, signed_base_proof, signed)
    for path, expected, limit in ((image, configured, protocol.IMAGE_BYTES),
                                  (base, signed_base, protocol.IMAGE_BYTES),
                                  (signature, signed_base_proof, 64)):
        _need(runtime._read_file(path, limit) == expected, "input changed after inspection")
    return result


def prepare_refresh_bytes(current: bytes, old_base: bytes, old_signature: bytes,
                          replacement: bytes, replacement_signature: bytes,
                          trusted_key: bytes, *, version: str, channel: str = "beta",
                          current_version: str | None = None) -> tuple[bytes, dict]:
    """Authenticate both complete originals and validate used data, without I/O."""
    expected_current = version if current_version is None else current_version
    old = runtime.inspect_base(old_base, old_signature, trusted_key, version=expected_current, channel=channel)
    new = runtime.inspect_base(replacement, replacement_signature, trusted_key, version=version, channel=channel)
    before, after = old["runtime"]["profile"], new["runtime"]["profile"]
    _need(before["operator_public_key"] == after["operator_public_key"]
          and before["data"] == after["data"], "same operator and complete data identity required")
    retained = _inspect_bound_data(current, old_base, before)
    data = current[storage.DATA_OFFSET:]
    _need(retained_data(data, after) == retained, "replacement data binding differs")
    output = replacement[:storage.DATA_OFFSET] + data
    receipt = {"schema": SCHEMA, "board_target": protocol.TARGET, "version": new["version"], "channel": channel,
               "current_version": old["version"], "replacement_version": new["version"],
               "current": _pin(current), "original_base": old["image"], "replacement_base": new["image"],
               "original_boot": old["boot_partition"], "replacement_boot": new["boot_partition"],
               "output": _pin(output), "operator_data": retained,
               "original_roles": old["runtime"]["actual_roles"], "replacement_roles": new["runtime"]["actual_roles"],
               "original_profile": old["runtime"]["profile_bytes"], "replacement_profile": new["runtime"]["profile_bytes"],
               "both_original_whole_signatures_verified": True, "both_original_runtime_profiles_verified": True,
               "same_version_channel_component_refresh": old["version"] == new["version"],
               "operator_data_byte_identical": True,
               "boot_changed": old_base[:storage.DATA_OFFSET] != replacement[:storage.DATA_OFFSET],
               "output_whole_publisher_signature_claim": False,
               "original_signed_bases_and_signatures_must_be_retained": True,
               "signing_performed": False, "device_contact": "none", "network_contact": "none",
               "physical_install_or_boot_verified": False, "hardware_authority": "none"}
    return output, receipt


def _verify_output(raw, expected, replacement, plan, trusted_key, *, version, channel):
    _need(raw == expected and raw[:storage.DATA_OFFSET] == replacement[:storage.DATA_OFFSET],
          "complete output or replacement BOOT readback differs")
    files = fat.read_boot_partition(raw[storage.BOOT_OFFSET:storage.DATA_OFFSET])
    roots = [body for name, body in files.items() if name.endswith("/ramdisk.uimage")]
    _need(len(roots) == 1, "one actual output ramdisk required")
    observed = runtime.verify_runtime(roots[0], trusted_key, version=version, channel=channel)
    _need(observed["profile_bytes"] == plan["replacement_profile"]
          and observed["actual_roles"] == plan["replacement_roles"], "actual output roles/profile differ")
    _need(retained_data(raw[storage.DATA_OFFSET:], observed["profile"]) == plan["operator_data"],
          "complete retained output data differs")
    return {"complete_image_readback_verified": True, "replacement_boot_byte_identical": True,
            "output_runtime_signature_roles_and_profile_reverified": True,
            "output_full_retained_data_reverified": True}


def _paths(values):
    _need(type(values) is dict and set(values) == set(SOURCE_LIMITS), "exact six explicit input files required")
    return {name: ordinary._canonical(value) for name, value in values.items()}


def plan_files(values, *, version, channel="beta", current_version=None):
    paths = _paths(values)
    raw = {name: runtime._read_file(path, SOURCE_LIMITS[name]) for name, path in paths.items()}
    _, plan = prepare_refresh_bytes(raw["current_image"], raw["current_base"], raw["current_signature"],
        raw["replacement_base"], raw["replacement_signature"], runtime._publisher_key(raw["trusted_publisher_key"]),
        version=version, channel=channel, current_version=current_version)
    for name, path in paths.items():
        _need(runtime._read_file(path, SOURCE_LIMITS[name]) == raw[name], "input changed after planning")
    return {**plan, "state": "ordinary_s21_refresh_plan_verified", "filesystem_mutation": False}


def refresh_files(values, *, output, version, channel="beta", publish_bundle=False, current_version=None):
    """Publish a fresh private host-file copy through the anchored backend.

    The readback receipt records completed checks, not publisher authority or
    historical durability. Existing inputs and outputs are never overwritten.
    A failed job is preserved and never reported as accepted.
    """
    outcome = {"accepted": False, "requested_output": str(output), "output_created": False,
               "image_write_and_sync_returned": False, "readback_verified": False,
               "receipt_write_and_sync_returned": False, "directory_fsync_completed": False,
               "parent_fsync_completed": False}
    try:
        from . import modern_amlogic_management_copy as media_copy

        _need(ordinary._backend_available(),
              "publication requires the Linux anchored-file backend; plan remains portable")
        paths = _paths(values)
        output = ordinary._canonical(output)
        with ordinary._resources() as resources:
            directories, held = {}, {}
            for name, path in paths.items():
                if path.parent not in directories:
                    directory = ordinary._Directory(path.parent)
                    directories[path.parent] = directory
                    resources.append(directory)
                item = ordinary._File(directories[path.parent], path.name, SOURCE_LIMITS[name])
                held[name] = item
                resources.append(item)
            raw = {name: b"".join(item.chunks()) for name, item in held.items()}
            key = runtime._publisher_key(raw["trusted_publisher_key"])
            prepared, plan = prepare_refresh_bytes(raw["current_image"], raw["current_base"], raw["current_signature"],
                raw["replacement_base"], raw["replacement_signature"], key, version=version, channel=channel,
                current_version=current_version)
            for item in held.values():
                item.check()
            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            _need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                  "owned output parent without group/world write permission required")
            parent.check()
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
            outcome["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            image_name = media_copy.CONFIGURED if publish_bundle else IMAGE
            ordinary._write(directory, image_name, (prepared,))
            outcome["image_write_and_sync_returned"] = True
            image = ordinary._File(directory, image_name, protocol.IMAGE_BYTES)
            resources.append(image)
            observed = b"".join(image.chunks())
            checks = _verify_output(observed, prepared, raw["replacement_base"], plan, key,
                                    version=plan["replacement_version"], channel=plan["channel"])
            outcome["readback_verified"] = True
            for item in held.values():
                item.check()
            receipt = {**plan, **checks, "state": "ordinary_s21_refresh_readback_verified",
                       "input_snapshots_rechecked": True,
                       "input_files": {name: {"path": str(paths[name]), **_pin(body)} for name, body in raw.items()}}
            published = [image]
            bundle = {}
            if publish_bundle:
                bundle, companions = _publish_replacement_pair(directory, raw, plan, resources)
                published.extend(companions)
                receipt["published_bundle"] = bundle
            encoded = protocol.canonical(receipt)
            ordinary._write(directory, RECEIPT, (encoded,))
            outcome["receipt_write_and_sync_returned"] = True
            receipt_file = ordinary._File(directory, RECEIPT, 1024**2)
            resources.append(receipt_file)
            published.append(receipt_file)
            _need(b"".join(receipt_file.chunks()) == encoded, "receipt readback differs")
            os.fsync(directory.fd)
            outcome["directory_fsync_completed"] = True
            os.fsync(parent.fd)
            outcome["parent_fsync_completed"] = True
            for item in [*held.values(), *published]:
                item.check()
            directory.check()
            _need(set(os.listdir(directory.fd)) == {item.name for item in published}, "output namespace changed")
            result = {**receipt, "state": "ordinary_s21_boot_refresh_prepared",
                      "output_directory": str(output), "output_image": str(output / image_name),
                      "readback_receipt": str(output / RECEIPT)}
            if bundle:
                result.update(output_signed_base=str(output / bundle["signed_base"]),
                              output_signature=str(output / bundle["signature"]),
                              bundle_receipt=str(output / media_copy.RECEIPT))
        outcome["all_source_and_output_close_attempted"] = True
        outcome["accepted"] = True
        return {**result, "publication": outcome}
    except Exception as error:
        outcome["primary_error"] = repr(error)
        outcome["partial_output_preserved"] = outcome["output_created"]
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise RefreshError("S21 ordinary refresh failed: " + str(error), outcome) from error


def _publish_replacement_pair(directory, raw, plan, resources):
    from . import modern_amlogic_management_copy as media_copy

    pins = {media_copy.CONFIGURED: plan["output"]}
    companions = []
    for filename, source, pin in (
        (media_copy.IMAGE, "replacement_base", plan["replacement_base"]),
        (media_copy.SIGNATURE, "replacement_signature", _pin(raw["replacement_signature"])),
    ):
        ordinary._write(directory, filename, (raw[source],))
        item = ordinary._File(directory, filename, pin["bytes"])
        resources.append(item)
        companions.append(item)
        _need({"bytes": item.size, "sha256": item.sha} == pin, "signed replacement copy differs")
        pins[filename] = pin
    receipt = media_copy.copy_receipt(media_copy.CONFIGURED, pins, version=plan["version"], channel=plan["channel"])
    encoded = protocol.canonical(receipt)
    ordinary._write(directory, media_copy.RECEIPT, (encoded,))
    item = ordinary._File(directory, media_copy.RECEIPT, len(encoded))
    resources.append(item)
    companions.append(item)
    _need(b"".join(item.chunks()) == encoded, "install bundle receipt readback differs")
    return receipt, companions


def _cli_inputs(args):
    from .modern_amlogic_management_copy import select_management_inputs, select_signed_base

    current = (args.current_image, args.current_base, args.current_signature)
    if args.current_media is not None:
        _need(not any(current), "use --current-media or the three explicit current input files")
        image, base = select_management_inputs(args.current_media)
        _need(base is not None, "--current-media requires a configured image with its signed base pair")
        current = (image, base, Path(str(base) + ".sig"))
    _need(all(current), "supply --current-media or all three explicit current input files")

    replacement = (args.replacement_base, args.replacement_signature)
    if args.replacement_media is not None:
        _need(not any(replacement), "use --replacement-media or the two explicit replacement input files")
        base = select_signed_base(args.replacement_media)
        replacement = (base, Path(str(base) + ".sig"))
    _need(all(replacement), "supply --replacement-media or both explicit replacement input files")
    current_image, current_base, current_signature = current
    replacement_base, replacement_signature = replacement
    return {"current_image": current_image, "current_base": current_base, "current_signature": current_signature,
            "replacement_base": replacement_base, "replacement_signature": replacement_signature,
            "trusted_publisher_key": args.trusted_publisher_key}


def register_refresh(commands):
    modes = {"plan": "Verify both originals and review a refresh",
             "refresh": "Prepare a fresh ordinary image with the complete used data"}
    for operation, help_text in modes.items():
        command = commands.add_parser(operation, help=help_text)
        for name in SOURCE_LIMITS:
            command.add_argument("--" + name.replace("_", "-"), required=name == "trusted_publisher_key")
        command.add_argument("--current-media", help="Prepared configured image directory with its signed base pair")
        command.add_argument("--replacement-media", help="Replacement signed base image or directory containing its pair")
        command.add_argument("--release-version", required=True, help="Exact signed replacement release version")
        command.add_argument("--current-release-version",
                             help="Exact signed current version for a version change. Defaults to the replacement version.")
        command.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
        if operation == "refresh":
            outputs = command.add_mutually_exclusive_group(required=True)
            outputs.add_argument("--output", help="Fresh directory for the refreshed image and refresh receipt")
            outputs.add_argument("--output-bundle", help="Fresh directory with refreshed image and original signed replacement pair")
        command.set_defaults(func=run_refresh)


def run_refresh(args):
    try:
        values = _cli_inputs(args)
        if args.operation == "plan":
            result = plan_files(values, version=args.release_version, channel=args.release_channel,
                                current_version=args.current_release_version)
        else:
            result = refresh_files(values, output=args.output_bundle or args.output, version=args.release_version,
                                   channel=args.release_channel, publish_bundle=args.output_bundle is not None,
                                   current_version=args.current_release_version)
    except (OSError, ValueError) as error:
        payload = {"state": "ordinary_s21_refresh_failed", "message": str(error), "device_contact": "none"}
        if isinstance(error, RefreshError):
            payload["publication"] = error.outcome
        print(json.dumps(payload, indent=2, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    register_refresh(parser.add_subparsers(dest="operation", required=True))
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
