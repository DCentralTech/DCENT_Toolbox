# SPDX-License-Identifier: GPL-3.0-only
"""Prepare and verify the complete ordinary QEMU boot input for an S23 Amlogic model."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.serialization import load_pem_public_key

from . import am3_bb_volatile_model as portable
from . import current_sd_copy as ordinary
from . import s23e_model_layout as layout
from .flattened_device_tree import parse_fdt
from .s23_hydro_model_media import BOOT_BUNDLE_PROFILES, FIT, verify_local_model

CARD = "card.img"
RECEIPT = "BOOT-BUNDLE.json"
SCHEMA = "dcentos.s23-amlogic-qemu-boot-bundle/v1"
_LOADER = {"bytes": 1527176, "sha256": "99a9791824fb236d03dc116da73b794832d5516e731f292f4338503d3d2e7cb6"}
_BASE_CONTROL_SHA256 = "4eb8eed301e52dbb33603b8c7a9971bc0f64fc93d01f0effe87db03de0335772"
_SEEDS = {"rng-seed", "kaslr-seed"}
_KEY_PROPERTIES = {"required", "algo", "key-name-hint", "rsa,modulus", "rsa,exponent",
                   "rsa,num-bits", "rsa,r-squared", "rsa,n0-inverse"}
_BUNDLE_FILES = {CARD, layout.LOADER_NAME, layout.CONTROL_NAME, RECEIPT}


@dataclass(frozen=True)
class ModelBootTrust:
    """Independently obtained release inputs used at both ends of a transfer."""

    management_directory: Path
    management_public_key: Path
    fit_public_key: Path
    raw_image_sha256: str


def _base_control_digest(tree):
    # The QEMU device layout and every other property are fixed. Two seed
    # values vary on newly generated trees, but their locations and sizes do not.
    nodes = []
    for node in sorted(tree.nodes, key=lambda entry: entry.path):
        if node.path == "/signature" or node.path.startswith("/signature/"):
            continue
        properties = []
        for field in node.properties:
            value = bytes(len(field.value)) if node.path == "/chosen" and field.name in _SEEDS else field.value
            properties.append((field.name, value.hex()))
        nodes.append((node.path, sorted(properties)))
    facts = (tree.header.boot_cpu_id, [(item.address, item.size) for item in tree.reservations], nodes)
    return sha256(json.dumps(facts, separators=(",", ":")).encode("ascii")).hexdigest()


def _verify_boot_assets(loader, control, fit_public, profile):
    if {"bytes": len(loader), "sha256": sha256(loader).hexdigest()} != _LOADER:
        raise ValueError("Pinned upstream ARM64 QEMU U-Boot required")
    tree = parse_fdt(control)
    if tree.header.total_size != len(control) or _base_control_digest(tree) != _BASE_CONTROL_SHA256:
        raise ValueError("Control DTB differs from the qualified Cortex-A53 QEMU board")
    key_node = f"/signature/key-{profile.key}"
    layout._verify_fit_control_key(tree, load_pem_public_key(fit_public), profile.key)
    if tree.require_node("/signature").properties or {
        field.name for field in tree.require_node(key_node).properties
    } != _KEY_PROPERTIES:
        raise ValueError("Unexpected policy properties in the exact required U-Boot FIT key")


def _read_asset(directory, name, limit, resources):
    source = ordinary._File(directory, name, limit)
    resources.append(source)
    body = b"".join(source.chunks())
    if sha256(body).hexdigest() != source.sha:
        raise ValueError(f"Boot bundle input changed during read: {name}")
    return body


def _observe(directory, image, trust, profile, work, resources, *, staged_card=None):
    loader = _read_asset(directory, layout.LOADER_NAME, 2 * portable.MIB, resources)
    control = _read_asset(directory, layout.CONTROL_NAME, 2 * portable.MIB, resources)
    fit_public = portable.read_file(trust.fit_public_key, 4096, resources)
    _verify_boot_assets(loader, control, fit_public, profile)
    # Both verifiers use the identical independently supplied key snapshot.
    key_snapshot = work / "independent-fit.pub"
    key_snapshot.write_bytes(fit_public)
    card = verify_local_model(image, key_snapshot, trust.raw_image_sha256,
                              trust.management_directory, trust.management_public_key,
                              output=staged_card, model=profile)
    files = {
        CARD: {"bytes": card["image_bytes"], "sha256": card["image_sha256"]},
        layout.LOADER_NAME: _LOADER.copy(),
        layout.CONTROL_NAME: {"bytes": len(control), "sha256": sha256(control).hexdigest()},
    }
    receipt = {"schema": SCHEMA, "state": "signed_qemu_boot_bundle_verified",
               "board_target": profile.target, **profile.identity(),
               "files": files, "fit": card["fit"], "required_fit_configuration": profile.configuration,
               "fit_location": FIT, "fit_public_key_sha256": card["public_key_sha256"],
               "control_requires_fit_configuration_key": True, "model_only": True,
               "physical_boot_verified": False, "boot_or_install_authority": False,
               "device_contact": "none", "network_contact": "none"}
    for held in resources:
        held.check()
    return receipt, loader, control


def prepare_boot_bundle(target, assets, image, trust, output):
    """Publish the three verified boot inputs and their canonical receipt."""
    ordinary._require_backend()
    profile = BOOT_BUNDLE_PROFILES[target]
    output = ordinary._canonical(output)
    with ExitStack() as cleanup, ordinary._resources() as resources:
        directory = ordinary._Directory(assets)
        resources.append(directory)
        parent = ordinary._Directory(output.parent)
        resources.append(parent)
        layout._owned(parent)
        if output.exists():
            raise ValueError("Choose a new output directory for the boot bundle")
        work = Path(cleanup.enter_context(TemporaryDirectory(prefix=".dcent-s23-boot-", dir=parent.path)))
        receipt, loader, control = _observe(directory, image, trust, profile, work, resources,
                                            staged_card=work / CARD)
        (work / layout.LOADER_NAME).write_bytes(loader)
        (work / layout.CONTROL_NAME).write_bytes(control)
        layout._publish(parent, output, work, receipt["files"], receipt, cleanup, receipt_name=RECEIPT)
    return {**receipt, "action": "prepare", "bundle": str(output),
            "receipt_sha256": sha256(ordinary._encoded(receipt)).hexdigest()}


def verify_boot_bundle(target, bundle, trust):
    """Reauthenticate a transported bundle and compare its complete local receipt."""
    ordinary._require_backend()
    profile = BOOT_BUNDLE_PROFILES[target]
    with ordinary._resources() as resources, TemporaryDirectory(prefix=".dcent-s23-boot-") as temp:
        directory = ordinary._Directory(bundle)
        resources.append(directory)
        receipt, _, _, claimed = _verified_bundle(directory, trust, profile, Path(temp), resources)
    return {**receipt, "action": "verify", "bundle": str(directory.path),
            "receipt_sha256": sha256(claimed).hexdigest()}


def _verified_bundle(directory, trust, profile, work, resources):
    if set(os.listdir(directory.fd)) != _BUNDLE_FILES:
        raise ValueError("Expected exactly the Amlogic QEMU card, loader, control tree and boot receipt")
    claimed = _read_asset(directory, RECEIPT, 8192, resources)
    receipt, loader, control = _observe(directory, directory.path / CARD, trust, profile, work, resources)
    if set(os.listdir(directory.fd)) != _BUNDLE_FILES or claimed != ordinary._encoded(receipt):
        raise ValueError("Boot bundle receipt differs from the verified inputs")
    return receipt, loader, control, claimed


def copy_boot_bundle(target, bundle, trust, output, *, resume=False):
    """Copy authenticated boot inputs to an owned directory, resuming exact prefixes."""
    ordinary._require_backend()
    profile = BOOT_BUNDLE_PROFILES[target]
    output = ordinary._canonical(output)
    with ordinary._resources() as sources, ordinary._resources() as destinations:
        source = ordinary._Directory(bundle)
        sources.append(source)
        ordinary._need(source.path != output and source.path not in output.parents,
                       "Use an output directory separate from the source bundle")
        card = ordinary._File(source, CARD, portable.IMAGE_BYTES)
        sources.append(card)
        with TemporaryDirectory(prefix=".dcent-amlogic-transfer-") as temp:
            receipt, loader, control, claimed = _verified_bundle(source, trust, profile, Path(temp), sources)
        ordinary._need({"bytes": card.size, "sha256": card.sha} == receipt["files"][CARD],
                       "Held source card differs from its verified boot bundle")
        receipt_digest = sha256(claimed).hexdigest()
        pins = {**receipt["files"], RECEIPT: {"bytes": len(claimed), "sha256": receipt_digest}}
        chunks = {CARD: card.chunks, layout.LOADER_NAME: partial(ordinary._bytes_chunks, loader),
                  layout.CONTROL_NAME: partial(ordinary._bytes_chunks, control),
                  RECEIPT: partial(ordinary._bytes_chunks, claimed)}
        parent = ordinary._Directory(output.parent)
        destinations.append(parent)
        layout._owned(parent)
        if not resume:
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
        destination = ordinary._Directory(output, parent=parent)
        destinations.append(destination)
        ordinary._lock_copy_directory(destination)
        existing = set(os.listdir(destination.fd))
        ordinary._need(existing <= pins.keys() if resume else not existing,
                       "Unexpected existing Amlogic boot bundle filenames")
        prefixes = {name: ordinary._verified_existing_prefix(destination, name, pins[name]["bytes"],
                                                              pins[name]["sha256"], chunks[name])
                    for name in sorted(existing)}
        retained = {name: prefix.st_size for name, prefix in prefixes.items()}
        os.fsync(parent.fd)
        verified_files = []
        for name, pin in pins.items():
            if name == RECEIPT:
                ordinary._sync_resumed_files(verified_files, prefixes)
                for item in sources:
                    item.check()
                ordinary._need(set(os.listdir(source.fd)) == _BUNDLE_FILES, "Source boot bundle namespace changed")
                names = set(os.listdir(destination.fd))
                ordinary._need(names - {RECEIPT} == pins.keys() - {RECEIPT}, "Copied boot bundle namespace differs")
                os.fsync(destination.fd)
            ordinary._complete_copy_file(destination, name, pin["bytes"], chunks[name], prefixes.get(name),
                                         sparse_resume=name == CARD)
            copied = ordinary._File(destination, name, pin["bytes"])
            destinations.append(copied)
            ordinary._need({"bytes": copied.size, "sha256": copied.sha} == pin,
                           f"Copied boot bundle bytes differ: {name}")
            verified_files.append(copied)
        ordinary._sync_resumed_files((verified_files[-1],), prefixes)
        os.fsync(destination.fd)
        os.fsync(parent.fd)
        for item in verified_files:
            item.check()
        destination.check()
        ordinary._need(set(os.listdir(destination.fd)) == _BUNDLE_FILES, "Copied boot bundle namespace differs")
    return {**receipt, "action": "resume" if resume else "copy", "source_bundle": str(source.path),
            "bundle": str(output), "receipt_sha256": receipt_digest, "retained_prefix_bytes": retained,
            "logical_bytes_written": sum(pin["bytes"] - retained.get(name, 0) for name, pin in pins.items())}
