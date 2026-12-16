# SPDX-License-Identifier: GPL-3.0-only
"""Verify and copy an exact S21 DEVELOPMENT managed card as ordinary files.

The configured release authority authenticates the whole image and producer
attestation. This consumer does not traverse nested FAT or execute a compiler,
donor extractor, restart helper, SSH client, firmware or physical card writer.
The initial recipe deliberately retains its disposable model-key TEST scope.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re

from . import current_sd_copy as ordinary
from .amlogic_native_sd import _geometry as _fixed_64MiB_geometry
from .install_package import verify_detached_release_signature
from .native_sd_image import _unique

SCHEMA = "dcentos.modern-S21-managed-sd-envelope/v1"
PURPOSE = "modern-S21-resident-update-restricted-init"
TARGET = "am3-s21"
IMAGE = "managed-sd.img"
IMAGE_BYTES = 64 * 1024**2
MANIFEST_MAX = 128 * 1024
RESIDENT = {"bytes": 923584, "sha256": "0b11dbd22c8e8df12587cefc3b381c4ab6e840b2a03eba8bac36d9209ed6b8c3"}
KERNEL = {"bytes": 14960648, "sha256": "d5013ac9f545df3b0792ea2cd8902b51e323bbb6f73ff0fea17bbee9f6157fe6"}
DTB = {"bytes": 20945, "sha256": "540c1770543d9620e106ea4287c2a534f5efd85c912e97d6be6295930506b257"}
PACKAGE = {"bytes": 44677120, "sha256": "9a6a1883add49ae98bd2607cfabe938c5d8277a0a03af6ca20456809297365dc"}
ROOT = {"bytes": 29675568, "sha256": "403d52d5f6ba120215446f4318fd81f56aba74c687b629c94a20280b7deb9c5e"}
PUBLIC_KEY = {"bytes": 115, "sha256": "8e4f8db45fc15512007bb21d5cfd4010ae29a6846f11e17ab03bbc23b1ac584c"}
HELPER = {"bytes": 705816, "sha256": "990e0c3d3ed1c3787938d172a1e10eaf234649f34da8630003880690db0aa880"}
RECIPE = "Oct23-DEVELOPMENT6508-disposable-model-key"
QUALIFICATION = {
    "card_result_sha256": "175e8c0e67cc9bbcf97812b9de8c4f3a6a5287f7abdf97b453f421b4305c82f7",
    "card_readback_sha256": "e4450769ed669d55413b059a24dafb0361fd17a1851b9454ceed6763eb48bd9e",
    "model_result_sha256": "19cb2531d96170876fcc4beb370d44ce0b28b1b25a831c908ec118e2dee1a9ec",
    "model_observations_sha256": "5596ae10fe1c104b7b00511536c1b9d99646629e02ad292508a06e0b0c0ceb03",
    "passive_model_join_sha256": "0bfb4c77ed3b6d11bd1e39053f80eb439daf92fa01343cdac990f61f807132f9",
}
ENTRY = {
    "operator_triggered_update_required": True,
    "insertion_only_boot_proven": False,
    "trusted_verified_media_required": True,
    "outer_script_authenticated": False,
    "outer_script_load_bounded": False,
    "resident_verify_absent_or_enabled_required": True,
    "bounded_console_forces_verify_yes": True,
    "bootloader_authenticates_guard": False,
    "payload_writes_boot_selector": False,
    "burn_files_included": False,
    "physical_boot_witnessed": False,
}
KEY_SCOPE = {"kind": "disposable-model-key-TEST-only", "public_key": PUBLIC_KEY,
             "private_client_key_included": False, "real_operator_identity_proven": False,
             "production_deployment_credential": False}
LIFECYCLE = (
    "S21 DEVELOPMENT card with a disposable TEST model key. Enter the exact resident update SD path; "
    "insertion-only boot is unproven. Use trusted verified media and ensure verify is unset or yes before entry, "
    "or use the supplied bounded console launcher. The Linux helper requests RESTART2(update); "
    "U-Boot reboot update and Linux BusyBox reboot update are different commands. "
    "The payload preserves stock boot selection. Physical boot qualification remains pending."
)


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def _need(condition, message):
    if not condition:
        raise ValueError(message)


def pin(body):
    return {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def _pin(value):
    return (isinstance(value, dict) and set(value) == {"bytes", "sha256"}
            and type(value["bytes"]) is int and 0 < value["bytes"] <= IMAGE_BYTES
            and isinstance(value["sha256"], str) and re.fullmatch("[0-9a-f]{64}", value["sha256"]) is not None)


def validate_envelope(value):
    _need(isinstance(value, dict) and set(value) == {
        "schema", "purpose", "board_target", "version", "recipe", "image", "resident_bl33", "kernel",
        "source_dtb", "producer_report", "producer_source", "qualification", "entry", "key_scope"},
        "Exact modern S21 envelope fields required")
    _need((value["schema"], value["purpose"], value["board_target"], value["recipe"])
          == (SCHEMA, PURPOSE, TARGET, RECIPE), "Modern S21 purpose, target or DEVELOPMENT recipe differs")
    _need(value["resident_bl33"] == RESIDENT and value["kernel"] == KERNEL and value["source_dtb"] == DTB,
          "Exact S21 resident/kernel/source-DTB tuple differs")
    for field, expected in (("entry", ENTRY), ("key_scope", KEY_SCOPE), ("qualification", QUALIFICATION)):
        _need(canonical(value[field]) == canonical(expected), "Modern S21 " + field + " differs")
    image = value["image"]
    _need(isinstance(image, dict) and set(image) == {"name", "bytes", "sha256"}
          and image["name"] == IMAGE and image["bytes"] == IMAGE_BYTES
          and _pin({k: image[k] for k in ("bytes", "sha256")}), "Complete modern card identity required")
    _need(isinstance(value["version"], str) and 0 < len(value["version"]) <= 128
          and all(32 <= ord(c) != 127 for c in value["version"]), "Bounded release label required")
    provenance = value["producer_source"]
    _need(isinstance(provenance, dict) and set(provenance) == {"source_manifest_sha256", "producer_sha256"}
          and all(isinstance(v, str) and re.fullmatch("[0-9a-f]{64}", v) for v in provenance.values()),
          "Explicit envelope-producer source identities required")
    report = value["producer_report"]
    _need(isinstance(report, dict), "Managed producer report required")
    _need((report.get("schema"), report.get("board_target"), report.get("status"))
          == ("dcentos.modern-aml-restricted-init-sd/v1", TARGET, "DEVELOPMENT_ORIGINAL_RESTRICTED_INIT_MEDIA"),
          "Exact DEVELOPMENT managed producer required")
    _need(report.get("resident_bl33_required") == RESIDENT and report.get("source_dtb") == DTB
          and report.get("source_package") == PACKAGE and report.get("linux_helper") == HELPER,
          "Managed producer source/helper tuple differs")
    _need(report.get("bootargs") == "console=ttyAML0,115200n8 rdinit=/init"
          and report.get("entry") == "operator Linux RESTART2(update) -> resident default update -> aml_autoscript",
          "Original-init and update-entry contracts differ")
    for flag in ("original_init_selected", "external_media_marker_preserved", "early_helper_decision_preserved",
                 "trusted_verified_media_required", "resident_verify_absent_or_enabled_required"):
        _need(report.get(flag) is True, "Managed producer flag differs: " + flag)
    for flag in ("operator_key_ownership_proven", "init_or_SSH_executed", "early_readiness_or_storage_fabricated",
                 "normal_service_posture_forced", "daemon_started", "current_source_runtime_rebuild",
                 "new_release_signature_created", "bootloader_authenticates_guard", "hardware_tuple_observed",
                 "physical_boot_witnessed", "persistent_install_performed", "boot_selector_written_by_payload",
                 "outer_script_load_bounded", "outer_script_authenticated"):
        _need(report.get(flag) is False, "Managed scope differs: " + flag)
    root = report.get("derived_root")
    _need(isinstance(root, dict) and root.get("derived_ramdisk") == ROOT
          and root.get("runtime_development_signature_inherited_on_unchanged_roles") is True
          and root.get("original_init_and_early_worker_unchanged") is True
          and root.get("passwords_and_mutation_policy_unchanged") is True,
          "Original public-only root/role contract differs")
    derivation = root.get("derivation")
    _need(isinstance(derivation, dict) and derivation.get("added_public_key") == PUBLIC_KEY
          and derivation.get("added_cpio_path") == "./etc/dcentos/management-authorized-key.pub"
          and derivation.get("added_file_mode") == 0o100644
          and derivation.get("added_file_uid_gid_nlink") == [0, 0, 1]
          and derivation.get("all_original_records_and_member_metadata_unchanged") is True,
          "Exact disposable public-key addition required")
    prefix = "dcentos/s21-managed/" + ROOT["sha256"] + "/"
    _need(report.get("copy_directory") == "/" + prefix.rstrip("/"), "Managed content directory differs")
    members = report.get("members")
    _need(isinstance(members, dict) and set(members) == {"Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"}
          and all(_pin(v) for v in members.values()) and members["Image"] == KERNEL
          and members["ramdisk.uimage"] == ROOT, "Managed payload identities differ")
    card = report.get("card")
    _need(isinstance(card, dict) and card.get("image") == {k: image[k] for k in ("bytes", "sha256")}
          and card.get("mtools_complete_readback") is True, "Whole producer card readback required")
    files = report.get("card_files")
    names = {"aml_autoscript", "DCENT-MANAGED.cmd", "dcent-aml-restart2-update",
             "DCENT-S21-MANAGED.txt", "DCENT-S21-MANAGED.json"} | {
                 prefix + n for n in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin", "boot-managed.scr")}
    _need(isinstance(files, dict) and set(files) == names and all(_pin(v) for v in files.values())
          and card.get("files") == files, "Exact ten-member managed census required")
    _need(all(files[prefix + n] == p for n, p in members.items())
          and files["dcent-aml-restart2-update"] == HELPER
          and 72 < files["aml_autoscript"]["bytes"] < 65536
          and 72 < files[prefix + "boot-managed.scr"]["bytes"] < 65536,
          "Managed payload/helper/script joins differ")
    userspace = report.get("source_userspace")
    _need(isinstance(userspace, dict), "Retained source userspace object required")
    runtime = userspace.get("runtime")
    _need(isinstance(runtime, dict) and runtime.get("board_target") == TARGET and runtime.get("version") == "0.10.0"
          and runtime.get("daemon_sha256") == "f44abd428bef29db0fea92cff2464e0a72dc5d93170ab77ca0702099b91cc444",
          "Retained DEVELOPMENT runtime differs")


def _bundle(path, resources, directory=None):
    _need(ordinary._backend_available(), "Modern card copy requires the Linux anchored-file backend")
    path = ordinary._canonical(path)
    if path.is_dir():
        path /= IMAGE
    _need(path.name == IMAGE, "Use the exact managed-sd.img release filename")
    if directory is None:
        directory = ordinary._Directory(path.parent)
        resources.append(directory)
    _need(directory.path == path.parent, "Modern release differs from held directory")
    files = []
    for suffix, maximum in ((".manifest.json", MANIFEST_MAX), (".sig", 64)):
        item = ordinary._File(directory, IMAGE + suffix, maximum)
        resources.append(item)
        files.append(item)
    metadata, signature = (b"".join(item.chunks()) for item in files)
    _need(len(signature) == 64, "Raw64-byte modern envelope signature required")
    error = verify_detached_release_signature(manifest_bytes=metadata, signature=signature, embedded_pubkey=None)
    _need(error is None, error)
    manifest = json.loads(metadata, object_pairs_hook=_unique)
    _need(canonical(manifest) == metadata, "Canonical modern envelope bytes required")
    validate_envelope(manifest)
    image = ordinary._File(directory, IMAGE, IMAGE_BYTES)
    resources.append(image)
    _need(image.size == IMAGE_BYTES and image.sha == manifest["image"]["sha256"], "Complete signed modern card digest differs")
    try:
        _fixed_64MiB_geometry(image)
    except ValueError as error:
        raise ValueError(str(error).replace("Classic", "Modern S21")) from error
    files.append(image)
    for item in files:
        item.check()
    return directory, files, manifest, {"manifest_sha256": hashlib.sha256(metadata).hexdigest(), **manifest}


def inspect_native_card(path, target=TARGET):
    _need(target == TARGET, "Exact modern S21 target required")
    with ordinary._resources() as resources:
        _, files, manifest, identity = _bundle(path, resources)
        return {"state": "signed_modern_S21_card_reviewed", "board_target": TARGET,
                "image_path": str(files[-1].path), "image_sha256": manifest["image"]["sha256"],
                "image_bytes": IMAGE_BYTES, "version": manifest["version"], "recipe": RECIPE,
                "release_authentication_verified": True, "proof_scope": "signed_whole_card_and_exact_DEVELOPMENT_entry_contract",
                "lifecycle": LIFECYCLE, "physical_boot_witnessed": False, "device_contact": "none",
                "network_contact": "none", "nand_writes": False, "production_deployment_credential": False,
                "identity": identity, "copy_files": [item.row() for item in files]}


def prepare_native_card(path, target=TARGET, *, output=None, operation="prepare"):
    _need(operation in ("prepare", "recovery"), "Modern S21 native card operation must be prepare or recovery")
    expected = inspect_native_card(path, target)
    if output is None:
        return {**expected, "operation": operation}
    outcome = {"accepted": False, "output_created": False, "release_files_synced": 0, "receipt_synced": False}
    try:
        source = Path(expected["image_path"])
        output = ordinary._canonical(output)
        _need(output != source.parent and source.parent not in output.parents, "Output must be outside original release directory")
        with ordinary._resources() as resources:
            _, files, _, identity = _bundle(source, resources)
            _need(identity == expected["identity"] and [item.row() for item in files] == expected["copy_files"],
                  "Modern S21 release source changed since review")
            parent = ordinary._Directory(output.parent)
            resources.append(parent)
            parent_stat = os.fstat(parent.fd)
            _need(parent_stat.st_uid == os.geteuid() and not parent_stat.st_mode & 0o022,
                  "Choose an owned output parent without group or world write permission")
            os.mkdir(output.name, 0o700, dir_fd=parent.fd)
            outcome["output_created"] = True
            directory = ordinary._Directory(output, parent=parent)
            resources.append(directory)
            for item in files:
                ordinary._write(directory, item.name, item.chunks())
                outcome["release_files_synced"] += 1
            _, copied, _, observed = _bundle(output / IMAGE, resources, directory)
            _need(observed == identity, "Copied signed Modern S21 card identity differs")
            for item in files:
                item.check()
            receipt = canonical({"schema": "dcentos.toolbox.modern-S21-card-copy/v1", "purpose": PURPOSE,
                                 "board_target": TARGET, "operation": operation, "image": expected["identity"]["image"],
                                 "release_manifest_sha256": identity["manifest_sha256"], "full_output_readback": True,
                                 "physical_boot_witnessed": False})
            ordinary._write(directory, IMAGE + ".copy.json", (receipt,))
            outcome["receipt_synced"] = True
            receipt_file = ordinary._File(directory, IMAGE + ".copy.json", 4096)
            resources.append(receipt_file)
            _need(b"".join(receipt_file.chunks()) == receipt, "Local Modern S21 copy receipt differs")
            os.fsync(directory.fd)
            os.fsync(parent.fd)
            for item in files + copied + [receipt_file]:
                item.check()
            _need(set(os.listdir(directory.fd)) == {item.name for item in copied} | {IMAGE + ".copy.json"},
                  "Modern S21 output namespace changed")
        outcome["accepted"] = True
        outcome["all_source_and_output_close_attempted"] = True
        return {**expected, "state": "signed_modern_S21_card_prepared", "operation": operation,
                "output_image": str(output / IMAGE), "preparation_receipt": str(output / (IMAGE + ".copy.json")),
                "full_output_readback": True, "publication": outcome}
    except BaseException as error:
        outcome.update(primary_error=repr(error), partial_output_preserved=outcome["output_created"])
        if isinstance(error, ordinary.CopyError):
            outcome["failure_details"] = error.outcome
        raise ordinary.CopyError("Modern S21 card copy incomplete: " + str(error), outcome) from error
