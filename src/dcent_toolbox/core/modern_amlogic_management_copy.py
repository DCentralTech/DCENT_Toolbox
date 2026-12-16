# SPDX-License-Identifier: GPL-3.0-only
"""Materialize authenticated S21 management media with complete host-file readback."""
from __future__ import annotations

from functools import partial
import os
from pathlib import Path

from . import current_sd_copy as ordinary
from . import modern_amlogic_management_profile as protocol
from . import modern_amlogic_management_refresh as refresh
from . import modern_amlogic_management_runtime as runtime
from .modern_amlogic_management_base import IMAGE, SIGNATURE
from .native_sd_image import read_regular_snapshot

CONFIGURED = "management-configured.img"
RECEIPT = "management-media.readback.json"
COPY_SCHEMA = "dcentos.modern-S21-management-file-copy/v1"
RECEIPT_LIMIT = 4096


def _directory_names(path):
    directory = ordinary._canonical(path)
    return directory, {entry.name for entry in directory.iterdir()}


def _signed_pair(directory, names):
    pairs = [name for name in names if name.endswith(".img") and name + ".sig" in names]
    if len(pairs) != 1:
        raise ValueError("Select a directory with one signed S21 .img pair, or supply its exact image file.")
    return directory / pairs[0]


def select_signed_base(path):
    """Locate an original signed base by image path or by its pair directory."""
    base = Path(path)
    return _signed_pair(*_directory_names(base)) if base.is_dir() else base


def select_management_inputs(image, signed_base=None):
    """Locate the primary image and optional signed base before authenticating them."""
    image = Path(image)
    if signed_base is not None:
        signed_base = select_signed_base(signed_base)
        if image.is_dir():
            directory, names = _directory_names(image)
            candidates = [name for name in names if name.endswith(".img") and name + ".sig" not in names]
            if len(candidates) != 1:
                raise ValueError("Select one configured S21 .img in the payload directory, or supply its exact file.")
            image = directory / candidates[0]
        if image.suffix != ".img" or signed_base.suffix != ".img":
            raise ValueError("Supply the configured .img and original --signed-base .img.")
        return image, signed_base

    if image.is_dir():
        directory, names = _directory_names(image)
        base = _signed_pair(directory, names)
        if RECEIPT not in names:
            configured_images = {CONFIGURED, refresh.IMAGE}.intersection(names) - {base.name}
            if len(configured_images) > 1:
                raise ValueError("Select the exact configured or refreshed S21 image and its --signed-base.")
            if configured_images:
                return directory / configured_images.pop(), base
            return base, None
        # The copy receipt selects roles. The signed base and actual configured
        # contents are independently verified by the existing readers.
        receipt = runtime._document(
            read_regular_snapshot(directory / RECEIPT, RECEIPT_LIMIT, label="S21 copy receipt"),
            RECEIPT_LIMIT, canonical=True,
        )
        if ((receipt.get("schema"), receipt.get("signed_base"), receipt.get("signature"))
                != (COPY_SCHEMA, IMAGE, SIGNATURE) or base.name != IMAGE):
            raise ValueError("S21 copy receipt does not identify the canonical signed base pair.")
        selected = receipt.get("image")
        expected = CONFIGURED if CONFIGURED in names else IMAGE
        if selected != expected:
            raise ValueError("S21 copy receipt and primary image differ. Select the complete prepared bundle.")
        return (directory / CONFIGURED, base) if selected == CONFIGURED else (base, None)
    if image.suffix != ".img":
        raise ValueError("Supply the original .img with its detached .img.sig, or their directory.")
    return image, None


def copy_destination(path):
    output = ordinary._canonical(path)
    new_directory = "Select a new S21 output directory under an existing parent."
    ordinary._need(output.parent.is_dir(), new_directory)
    ordinary._need(not output.exists(), new_directory +
                   " For an interrupted copy, run dcent s21-management-media resume-copy with "
                   "--expected-image-sha256 from independent release or preparation evidence.")
    return output


def _open_file(path, maximum, directories, resources):
    if path.parent not in directories:
        directories[path.parent] = ordinary._Directory(path.parent)
        resources.append(directories[path.parent])
    item = ordinary._File(directories[path.parent], path.name, maximum)
    resources.append(item)
    return item


def copy_receipt(image, files, *, version, channel):
    """Describe checked files in the layout consumed by the ordinary installer."""
    return {"schema": COPY_SCHEMA, "board_target": protocol.TARGET, "image": image, "signed_base": IMAGE,
            "signature": SIGNATURE, "files": files, "version": version, "channel": channel,
            "publisher_whole_image_signature_verified": image == IMAGE,
            "signed_base_whole_image_signature_verified": True,
            "full_output_readback": True, "physical_boot_verified": False}


def _verify_held_pins(raw, originals):
    pins = {name: runtime._pin(body) for name, body in raw.items()}
    for name, item in originals.items():
        ordinary._need(pins[name] == {"bytes": item.size, "sha256": item.sha},
                       "Authenticated bytes differ from their held inputs")
        item.check()
    return pins


def verify_management_bundle(bundle, trusted_key, *, version, channel="beta"):
    """Authenticate a prepared directory's media and independently reconstruct its copy receipt."""
    ordinary._require_backend()
    with ordinary._resources() as resources:
        directory = ordinary._Directory(bundle)
        resources.append(directory)
        names = set(os.listdir(directory.fd))
        ordinary._need(RECEIPT in names, "S21 management copy receipt is missing")
        ordinary._need(_signed_pair(directory.path, names).name == IMAGE,
                       "S21 management bundle requires the canonical signed base pair")
        selected = CONFIGURED if CONFIGURED in names else IMAGE
        limits = {IMAGE: protocol.IMAGE_BYTES, SIGNATURE: 64}
        if selected == CONFIGURED:
            limits[CONFIGURED] = protocol.IMAGE_BYTES

        receipt = ordinary._File(directory, RECEIPT, RECEIPT_LIMIT)
        resources.append(receipt)
        originals = {}
        for name, maximum in limits.items():
            item = ordinary._File(directory, name, maximum)
            resources.append(item)
            originals[name] = item
        raw = {name: b"".join(item.chunks()) for name, item in originals.items()}

        report = runtime.inspect_base(raw[IMAGE], raw[SIGNATURE], trusted_key,
                                      version=version, channel=channel)
        if selected == CONFIGURED:
            report = refresh._configured_report(raw[CONFIGURED], raw[IMAGE], raw[SIGNATURE], report)
        pins = _verify_held_pins(raw, originals)
        expected = copy_receipt(selected, pins, version=report["version"], channel=report["channel"])
        ordinary._need(b"".join(receipt.chunks()) == protocol.canonical(expected),
                       "S21 management copy receipt differs from authenticated media readback")
        receipt.check()
        directory.check()
        ordinary._need(set(os.listdir(directory.fd)) == names, "S21 management bundle namespace changed")
        result = {**expected, "state": "s21_management_bundle_verified",
                  "bundle": str(directory.path), "readback_receipt": str(receipt.path),
                  "readback_receipt_sha256": receipt.sha,
                  "configured_data_verified": selected == CONFIGURED,
                  "device_contact": "none", "network_contact": "none"}
    return result


def _resume_prefixes(directory, pins, chunks):
    names = set(os.listdir(directory.fd))
    ordinary._need(names <= pins.keys(), "Unexpected existing S21 management copy filenames")
    prefixes = {}
    preceding_complete = True
    for name, pin in pins.items():
        if name not in names:
            preceding_complete = False
            continue
        ordinary._need(preceding_complete, f"Existing {name} requires all earlier S21 copy files to be complete")
        prefix = ordinary._verified_existing_prefix(directory, name, pin["bytes"], pin["sha256"], chunks[name])
        prefixes[name] = prefix
        preceding_complete = prefix.st_size == pin["bytes"]
    return prefixes


def copy_management_media(image, trusted_key, *, output, signed_base=None, version=None, channel="beta",
                          resume=False, expected_image_sha256=None):
    """Copy a pristine signed pair, or a configured image with its signed original pair."""
    outcome = {"accepted": False, "source_verified": False, "output_created": False,
               "media_files_synced": 0, "full_output_readback": False, "receipt_synced": False,
               "directory_synced": False, "parent_synced": False}
    try:
        ordinary._require_backend()
        image_pin = ordinary.validate_resume_pin(resume, expected_image_sha256)
        if resume:
            output = ordinary._canonical(output)
            ordinary._need(output.is_dir(), "Resume requires an existing S21 output directory")
        else:
            output = copy_destination(output)
        image = ordinary._canonical(image)
        base = image if signed_base is None else ordinary._canonical(signed_base)
        signature = Path(str(base) + ".sig")
        with ordinary._resources() as resources:
            directories = {}
            originals = {
                IMAGE: _open_file(base, protocol.IMAGE_BYTES, directories, resources),
                SIGNATURE: _open_file(signature, 64, directories, resources),
            }
            raw = {name: b"".join(item.chunks()) for name, item in originals.items()}
            report = runtime.inspect_base(raw[IMAGE], raw[SIGNATURE], trusted_key, version=version, channel=channel)
            if signed_base is not None:
                originals[CONFIGURED] = _open_file(image, protocol.IMAGE_BYTES, directories, resources)
                raw[CONFIGURED] = b"".join(originals[CONFIGURED].chunks())
                report = refresh._configured_report(raw[CONFIGURED], raw[IMAGE], raw[SIGNATURE], report)
            published_pins = _verify_held_pins(raw, originals)
            selected = CONFIGURED if signed_base is not None else IMAGE
            if resume:
                ordinary._need(published_pins[selected]["sha256"] == image_pin,
                               "Authenticated S21 image SHA-256 differs from the supplied pin")
                ordinary._need(all(item.path.parent != output for item in originals.values()),
                               "Resume requires an output directory separate from the original S21 inputs")
            outcome["source_verified"] = True
            receipt = copy_receipt(selected, published_pins, version=report["version"], channel=report["channel"])
            encoded = protocol.canonical(receipt)
            pins = {**published_pins, RECEIPT: runtime._pin(encoded)}
            chunks = {name: partial(ordinary._bytes_chunks, body) for name, body in {**raw, RECEIPT: encoded}.items()}

            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            info = os.fstat(parent.fd)
            ordinary._need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                           "Choose an owned output parent without group or world write permission")
            parent.check()
            if not resume:
                os.mkdir(output.name, 0o700, dir_fd=parent.fd)
                outcome["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            ordinary._lock_copy_directory(directory)
            prefixes = {}
            if resume:
                outcome["existing_output_reused"] = True
                prefixes = _resume_prefixes(directory, pins, chunks)
                outcome["retained_prefix_bytes"] = {name: prefix.st_size for name, prefix in prefixes.items()}
                outcome["already_complete"] = len(prefixes) == len(pins) and all(
                    prefix.st_size == pins[name]["bytes"] for name, prefix in prefixes.items()
                )
            copied = []
            for name, body in raw.items():
                ordinary._complete_copy_file(directory, name, len(body), chunks[name], prefixes.get(name),
                                             sparse_resume=name.endswith(".img"))
                if not resume:
                    outcome["media_files_synced"] += 1
                item = ordinary._File(directory, name, len(body))
                resources.append(item)
                copied.append(item)
                ordinary._need({"bytes": item.size, "sha256": item.sha} == published_pins[name],
                               "Complete S21 media output readback differs")
            if resume:
                ordinary._sync_resumed_files(copied, prefixes)
                outcome["media_files_synced"] = len(copied)
            outcome["full_output_readback"] = True
            ordinary._complete_copy_file(directory, RECEIPT, len(encoded), chunks[RECEIPT], prefixes.get(RECEIPT))
            outcome["receipt_synced"] = True
            receipt_file = ordinary._File(directory, RECEIPT, len(encoded))
            resources.append(receipt_file)
            ordinary._need(b"".join(receipt_file.chunks()) == encoded, "S21 copy receipt readback differs")
            if resume:
                ordinary._sync_resumed_files([receipt_file], prefixes)
            os.fsync(directory.fd)
            outcome["directory_synced"] = True
            os.fsync(parent.fd)
            outcome["parent_synced"] = True
            for item in [*originals.values(), *copied, receipt_file]:
                item.check()
            ordinary._need(set(os.listdir(directory.fd)) == {*raw, RECEIPT}, "S21 output namespace differs")
        outcome["accepted"] = True
        return {**report, "output_directory": str(output), "output_image": str(output / selected),
                "output_signed_base": str(output / IMAGE), "output_signature": str(output / SIGNATURE),
                "readback_receipt": str(output / RECEIPT), "full_output_readback": True,
                "publication": outcome}
    except (OSError, ValueError, RecursionError) as error:
        outcome["partial_output_preserved"] = outcome["output_created"] or outcome.get("existing_output_reused", False)
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise ordinary.CopyError(str(error), outcome) from error
