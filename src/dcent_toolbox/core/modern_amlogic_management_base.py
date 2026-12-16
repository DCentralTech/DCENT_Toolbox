# SPDX-License-Identifier: GPL-3.0-only
"""Compose and seal a 128 MiB S21 management base using ordinary files."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from . import modern_amlogic_management_fat as fat
from . import modern_amlogic_management_profile as protocol
from . import modern_amlogic_management_runtime as runtime
from . import modern_amlogic_management_sd as storage

CANDIDATE = "management-base.candidate.img"
IMAGE = "management-base.img"
SIGNATURE = IMAGE + ".sig"


def _new_output(path):
    output = Path(path).absolute()
    protocol.need(output.parent.resolve(strict=True) == output.parent,
                  "direct existing output parent required")
    parent = output.parent.stat()
    protocol.need(os.name == "posix" and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
                  "caller-owned POSIX output parent without group or other write required")
    protocol.need(not os.path.lexists(output), "output directory already exists")
    return output


def _finish(output, receipt_name, receipt):
    """Write the success receipt only after artifact readback and sync."""
    storage._sync(output)
    storage._sync(output.parent)
    receipt_path = output / receipt_name
    pending = output / (receipt_name + ".pending")
    encoded = protocol.canonical(receipt)
    storage._write(pending, encoded)
    protocol.need(runtime._read_file(pending, len(encoded)) == encoded,
                  "completion receipt readback differs")
    os.replace(pending, receipt_path)
    try:
        storage._sync(output)
    except OSError:
        receipt_path.unlink()
        raise
    return receipt


def prepare(boot_path, boot_sha256, publisher_key_path, output, *, version, channel="beta"):
    """Build an unsigned image from a pinned FAT and its signed runtime profile."""
    output = _new_output(output)
    protocol.need(re.fullmatch(r"[0-9a-f]{64}", boot_sha256), "exact BOOT SHA-256 required")
    boot = runtime._read_file(boot_path, storage.BOOT_BYTES)
    boot_pin = storage.pin(boot)
    protocol.need(boot_pin["sha256"] == boot_sha256, "supplied BOOT digest differs")
    key_bytes = runtime._read_file(publisher_key_path, 4096)
    key = runtime._publisher_key(key_bytes)
    boot_members = fat.read_boot_partition(boot)
    contract = runtime._verify_boot_members(boot_members, key, version=version, channel=channel)
    profile = contract["profile"]
    tools = storage._filesystem_tools()
    tool_bodies = {name: storage._read(path, 64 * 1024**2) for name, path in tools.items()}
    commands = []

    with tempfile.TemporaryDirectory(prefix=".s21-format-", dir=output.parent) as scratch:
        work = Path(scratch)
        data = storage._format_pristine_data(work, profile["data"]["uuid"], tools, commands)
        data_report = storage.inspect_data(data, profile)
        raw = protocol.mbr() + bytes(storage.BOOT_OFFSET - 512) + boot + data
        protocol.need(len(raw) == protocol.IMAGE_BYTES, "assembled base size differs")
        output.mkdir(mode=0o700)
        candidate = output / CANDIDATE
        storage._write(candidate, raw)
        for index, command in enumerate(commands):
            name = f"command-{index}.log"
            log = (work / name).read_bytes()
            protocol.need(storage.pin(log) == command["log"], "formatter log changed")
            storage._write(output / name, log)

    observed = runtime._read_file(candidate, protocol.IMAGE_BYTES)
    protocol.need(observed == raw and storage.inspect_data(observed[storage.DATA_OFFSET:], profile) == data_report,
                  "candidate or pristine data readback differs")
    protocol.need(runtime._read_file(boot_path, storage.BOOT_BYTES) == boot
                  and runtime._read_file(publisher_key_path, 4096) == key_bytes,
                  "selected BOOT or publisher key changed")
    for name, path in tools.items():
        protocol.need(storage._read(path, 64 * 1024**2) == tool_bodies[name],
                      "selected filesystem tool changed")
    receipt = {"schema": "dcentos.modern-S21-management-base-candidate/v1",
               "image": storage.pin(observed), "boot_partition": boot_pin,
               "pristine_data": data_report, "runtime": contract,
               "formatter_commands": commands,
               "formatter_tools": {name: {"path": str(path), **storage.pin(tool_bodies[name])}
                                   for name, path in tools.items()},
               "ordinary_file_readback_verified": True,
               "publisher_whole_image_signature_verified": False,
               "resident_boot_admitted": False, "hardware_authority": "none"}
    return _finish(output, "CANDIDATE.json", receipt)


def seal(candidate_path, signature_path, publisher_key_path, output, *, version, channel="beta"):
    """Verify an external whole-image signature and carry the original bytes forward."""
    output = _new_output(output)
    raw = runtime._read_file(candidate_path, protocol.IMAGE_BYTES)
    signature = runtime._read_file(signature_path, 64)
    key_bytes = runtime._read_file(publisher_key_path, 4096)
    key = runtime._publisher_key(key_bytes)
    verified = runtime.inspect_base(raw, signature, key, version=version, channel=channel)
    output.mkdir(mode=0o700)
    image_path = output / IMAGE
    output_signature = output / SIGNATURE
    storage._write(image_path, raw)
    storage._write(output_signature, signature)
    observed = runtime._read_file(image_path, protocol.IMAGE_BYTES)
    observed_signature = runtime._read_file(output_signature, 64)
    protocol.need(observed == raw and observed_signature == signature, "signed pair readback differs")
    readback = runtime.inspect_base(observed, observed_signature, key, version=version, channel=channel)
    protocol.need(readback == verified, "readback inspection differs")
    protocol.need(runtime._read_file(candidate_path, protocol.IMAGE_BYTES) == raw
                  and runtime._read_file(signature_path, 64) == signature
                  and runtime._read_file(publisher_key_path, 4096) == key_bytes,
                  "selected candidate, signature or publisher key changed")
    receipt = {"schema": "dcentos.modern-S21-management-base-sealed/v1",
               "image": IMAGE, "signature": SIGNATURE, "signature_pin": storage.pin(signature),
               "whole_image_readback": readback}
    return _finish(output, "SEALED.json", receipt)


def register_base(operations, *, suffix="-base"):
    build = operations.add_parser("prepare" + suffix, help="Compose an unsigned candidate from an exact BOOT partition")
    build.add_argument("--boot-partition", required=True, type=Path)
    build.add_argument("--boot-sha256", required=True)
    build.set_defaults(base_action="prepare", func=run_base)
    finish = operations.add_parser("seal" + suffix, help="Verify an external signature and copy the exact signed pair")
    finish.add_argument("--candidate", required=True, type=Path)
    finish.add_argument("--signature", required=True, type=Path)
    finish.set_defaults(base_action="seal", func=run_base)
    for operation in (build, finish):
        operation.add_argument("--trusted-publisher-key", required=True, type=Path)
        operation.add_argument("--release-version", required=True)
        operation.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
        operation.add_argument("--output", required=True, type=Path)


def run_base(args):
    common = {"version": args.release_version, "channel": args.release_channel}
    try:
        if args.base_action == "prepare":
            result = prepare(args.boot_partition, args.boot_sha256, args.trusted_publisher_key, args.output, **common)
        else:
            result = seal(args.candidate, args.signature, args.trusted_publisher_key, args.output, **common)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(protocol.canonical(result).decode(), end="")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    register_base(parser.add_subparsers(required=True), suffix="")
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
