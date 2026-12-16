# SPDX-License-Identifier: GPL-3.0-only
"""Recover or verify ordinary S23e QEMU model media."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
from contextlib import ExitStack
from pathlib import Path

from . import s23e_model_layout as model
from .fit_configuration_signature import verify_fit_configuration_signature
from .flattened_device_tree import FdtLimits, parse_fdt
from .s23e_sd_inputs import PUBLIC_BMU, TARGET

ordinary = model.ordinary
need = model.need
SCHEMA = "dcentos.s23e-u2h-qemu-model-data-recovery/v1"
VERIFY_SCHEMA = "dcentos.s23e-u2h-qemu-model-verification/v1"
DATA_BYTES = 8 * 1024**2
DATA_END = model.DATA_OFFSET + DATA_BYTES
MARKER = b"s23e-u2h thermal model SD\n"
LIMITS = dict(zip(model.OUTPUT_FILES, (model.CARD_BYTES, 2 * 1024**2, 64 * 1024, 4096, 1024), strict=True))
# Readback pins from the exact fixture admitted by model.MODEL_PINS.
FIXTURE_MBR_SHA256 = "7843fd273105218c4d11e9d4f6bb7a12afe60b51ad33f89a94429e4b24185b87"
FIXTURE_DATA_SHA256 = "37e695290f566c54fe68156e915664a751a6ee6be6e3bc0224c93dbe5bc4046d"
FIXTURE_EXT2_ID = (0, 256, (56, 2, 3), bytes.fromhex("3eb3694fd5f542ea92c631dec14bf0ac"))
_OWNER_HANDOFF_BY_RAMDISK = {
    "03c6c189b3720577d34d53aed18443abdf83fa74c05b36cc9569754507d919c9": "fresh_owner_setup_only",
    "9c32c1413345706580598425a7666f6a13c306a3fe53da7727ac49f39cff9e94": "retained_owner_login_qualified",
}


def model_owner_handoff(fit_members):
    """Return the observed cold-boot capability for an authenticated ramdisk."""
    return _OWNER_HANDOFF_BY_RAMDISK.get(fit_members["runtime.ext2.gz"]["sha256"], "unqualified")


def _open(directory, name, limit, resources):
    selected = ordinary._File(directory, name, limit)
    resources.callback(selected.close)
    return selected


def _snapshot_used(path, work, resources, *, label="S23e"):
    path = ordinary._canonical(path)
    directory = ordinary._Directory(path.parent)
    resources.callback(directory.close)
    selected = _open(directory, path.name, model.CARD_BYTES, resources)
    need(selected.size == model.CARD_BYTES, f"Exact 128 MiB {label} model used card required")
    target = work / "used.raw"
    with target.open("xb") as copy:
        for chunk in selected.chunks():
            copy.write(chunk)
    need(model._digest_file(target) == {"bytes": selected.size, "sha256": selected.sha}, "Used card copy differs")
    return selected, target


def _validate_loader(work):
    control = work / model.CONTROL_NAME
    loader_bytes, loader_sha = model.MODEL_PINS["model_loader"]
    loader = (work / model.LOADER_NAME).read_bytes()
    need(len(loader) > loader_bytes and hashlib.sha256(loader[:loader_bytes]).hexdigest() == loader_sha
         and loader[loader_bytes:] == control.read_bytes(), "Upstream model loader and control binding differs")


def _verify_fit_profile(fit, expected_members, *, configuration_name=model.FIT_CONFIGURATION,
                        key_name=model.FIT_KEY, fit_label="S23e"):
    """Read the images selected by the exact signed configuration."""
    capacity = model.DATA_OFFSET - model.BOOT_OFFSET
    need(fit.stat().st_size <= capacity, f"{fit_label} QEMU FIT exceeds its BOOT partition")
    raw = fit.read_bytes()
    tree = parse_fdt(raw, record_structure=True, limits=FdtLimits(
        max_total_bytes=capacity, max_property_bytes=capacity, max_nodes=16, max_properties=64, max_depth=5,
        max_structure_regions=128,
    ))
    configuration = f"/configurations/{configuration_name}"
    signature = f"{configuration}/signature-1"
    roles = {"kernel": "linux", "fdt": "board", "ramdisk": "root"}
    need(tree.ascii_string("/configurations", "default") == configuration_name,
         f"Exact {fit_label} QEMU FIT default configuration required")
    need({prop.name for prop in tree.require_node(configuration).properties} == {"description", *roles},
         f"Exact {fit_label} QEMU FIT configuration properties required")
    need(all(tree.ascii_string(configuration, role) == image for role, image in roles.items()),
         f"{fit_label} QEMU FIT configuration must select the verified kernel, DTB and ramdisk")
    image_paths = tuple(f"/images/{name}" for name in roles.values())
    hashed_nodes = ("/", configuration, *(node for image in image_paths for node in (image, image + "/hash-1")))
    need({node.path for node in tree.nodes} == {*hashed_nodes, "/images", "/configurations", signature},
         f"Exact {fit_label} QEMU FIT node roster required")
    need(tree.ascii_string(signature, "algo") == "sha256,rsa2048"
         and tree.ascii_string(signature, "key-name-hint") == key_name
         and tree.string_list(signature, "sign-images") == tuple(roles)
         and tree.string_list(signature, "hashed-nodes") == hashed_nodes,
         f"{fit_label} QEMU FIT signature must cover the exact configuration and all three image roles")
    image_types = (
        {"type": "kernel", "os": "linux"},
        {"type": "flat_dt"},
        {"type": "ramdisk", "os": "linux"},
    )
    for image, image_type, member in zip(image_paths, image_types, model.RUNTIME_FILES[:3], strict=True):
        strings = {"arch": "arm", "compression": "none", **image_type}
        fields = {"description", "data", *strings}
        if image == "/images/linux":
            fields.update(("load", "entry"))
            need(tree.u32_cells(image, "load") == tree.u32_cells(image, "entry") == (0x02000000,),
                 f"Exact {fit_label} QEMU FIT Linux load and entry required")
        need({prop.name for prop in tree.require_node(image).properties} == fields
             and all(tree.ascii_string(image, name) == value for name, value in strings.items()),
             f"Exact {fit_label} QEMU FIT image layout required for {member}")
        data = tree.require_property(image, "data")
        digest = hashlib.sha256(data).digest()
        hash_node = f"{image}/hash-1"
        need(tree.ascii_string(hash_node, "algo") == "sha256"
             and tree.require_property(hash_node, "value") == digest
             and expected_members[member] == {"bytes": len(data), "sha256": digest.hex()},
             f"Signed model FIT member differs for {member}")
    return raw, tree, signature, hashed_nodes


def _verify_fit(work, checker, report, *, configuration_name=model.FIT_CONFIGURATION, key_name=model.FIT_KEY,
                fit_label="S23e", required_description=None):
    fit = work / model.FIT_NAME
    model._run(work, "mcopy", "-i", f"{work / model.IMAGE_NAME}@@{model.BOOT_OFFSET}", f"::/{model.FIT_NAME}", fit)
    need(model._digest_file(fit) == report["fit"], "FAT FIT readback differs from the pinned package")
    raw, tree, signature, hashed_nodes = _verify_fit_profile(
        fit, report["fit_members"], configuration_name=configuration_name, key_name=key_name, fit_label=fit_label)
    if required_description is not None:
        need(tree.ascii_string("/", "description") == required_description,
             f"Signed {fit_label} FIT stock release description differs")
    public = model._verify_fit_key(work, key_name)
    _validate_loader(work)
    if checker is not None:
        model._run(work, checker, "-f", fit, "-k", work / model.CONTROL_NAME)
    verify_fit_configuration_signature(raw, tree, signature, hashed_nodes, public)


def _package(base, expected_receipt, checker, work, resources, *, allow_recovered=False, verify_only=False):
    need(re.fullmatch(r"[0-9a-f]{64}", expected_receipt), "An independently retained model receipt SHA-256 is required")
    directory = ordinary._Directory(ordinary._canonical(base))
    resources.callback(directory.close)
    receipt = _open(directory, model.RECEIPT_NAME, 65536, resources)
    need(receipt.sha == expected_receipt, "Selected model package receipt differs from the independently supplied SHA-256")
    raw = b"".join(receipt.chunks())
    report = json.loads(raw)
    need(type(report) is dict and raw == ordinary._encoded(report), "Canonical model producer receipt required")
    need(report.get("board_target") == TARGET
         and report.get("model_only") is True and report.get("fit_required_key_verified") is True
         and report.get("required_model_configuration") == model.FIT_CONFIGURATION
         and report.get("permits_hardware_publication") is False,
         "Exact model-only S23e U2H package required")
    recovered = report.get("schema") == SCHEMA
    if allow_recovered and recovered:
        recovery_flags = ("both_signed_fits_reverified", "used_card_matches_signed_current_boot",
                          "replacement_boot_readback_matches",
                          "retained_ext2_read_only_check_passed", "retained_data_byte_identical")
        need(report.get("state") == "signed_qemu_model_data_recovery_prepared"
             and report.get("resident_loader_admission_verified") is False
             and all(report.get(flag) is True for flag in recovery_flags),
             "Exact completed S23e U2H model recovery receipt required")
        if "current_base_role" in report:
            need(report["current_base_role"] == "recovered"
                 and report.get("externally_pinned_current_and_replacement_receipts_verified") is True
                 and "externally_pinned_producer_receipts_verified" not in report,
                 "Chained S23e model receipt must identify both independently pinned inputs")
        else:
            need(report.get("externally_pinned_producer_receipts_verified") is True
                 and "externally_pinned_current_and_replacement_receipts_verified" not in report,
                 "Exact completed S23e U2H model recovery receipt required")
        for name in ("current_receipt_sha256", "replacement_receipt_sha256"):
            digest = report.get(name)
            need(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
                 f"Independently verified receipt reference required for {name}")
    else:
        stock_bmu = report.get("stock_bmu")
        need(report.get("schema") == model.SCHEMA and report.get("state") == "signed_qemu_model_media_prepared"
             and report.get("preserved_fixture_data") is True
             and report.get("first_party_runtime_namespace_verified") is True
             and type(stock_bmu) is dict and stock_bmu.get("sha256") == PUBLIC_BMU[1],
             "Exact pristine signed S23e U2H QEMU producer package required")
    if recovered or verify_only:
        need(report.get("physical_boot_verified") is False
             and report.get("device_contact") == report.get("network_contact") == "none",
             "Model receipt must preserve guest-only authority")
        if not recovered:
            need(report.get("stock_loader_admission_verified") is False,
                 "Producer receipt cannot assert resident loader admission")
    need(type(report.get("files")) is dict and set(report["files"]) == set(model.OUTPUT_FILES),
         "Exact model package file roster required")
    need(type(report.get("fit_members")) is dict and set(report["fit_members"]) == set(model.RUNTIME_FILES[:3]),
         "Exact signed FIT role roster required")
    for role, filename in zip(("kernel", "dtb"), model.RUNTIME_FILES[:2], strict=True):
        size, digest = model.STOCK_ROLE_PINS[role]
        need(report["fit_members"][filename] == {"bytes": size, "sha256": digest},
             f"Exact authenticated FR-1.8 {role} required")
    need(set(os.listdir(directory.fd)) == set(model.OUTPUT_FILES) | {model.RECEIPT_NAME},
         "Only the original model package files are allowed")
    work.mkdir()
    held = [receipt]
    for name, limit in LIMITS.items():
        pin = report["files"][name]
        need(type(pin) is dict and type(pin.get("bytes")) is int and 0 < pin["bytes"] <= limit
             and type(pin.get("sha256")) is str and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"]),
             f"Bounded package file pin required for {name}")
        held.append(model._capture(directory.path / name, pin, work / name, resources))
    need(report["files"][model.IMAGE_NAME]["bytes"] == model.CARD_BYTES, "Exact 128 MiB model base required")
    need((work / "BOOTARGS.txt").read_text() == model.BOOTARGS + " dcent.model=s23e-thermal-v1\n",
         "Exact model boot arguments required")
    _verify_fit(work, checker, report)
    directory.check()
    need(set(os.listdir(directory.fd)) == set(model.OUTPUT_FILES) | {model.RECEIPT_NAME},
         "Model package inventory changed during verification")
    return held, report


def _extent(path, start, stop):
    with path.open("rb") as data:
        data.seek(start)
        result = data.read(stop - start)
    need(len(result) == stop - start, "Complete ordinary SD range required")
    return result


def _same_extent(first, second, begin, end):
    with first.open("rb") as left, second.open("rb") as right:
        left.seek(begin)
        right.seek(begin)
        for offset in range(begin, end, 1024**2):
            limit = min(1024**2, end - offset)
            data = left.read(limit)
            if len(data) != limit or data != right.read(limit):
                return False
    return True


def _filesystem_id(data):
    header = data[1024:2048]
    need(len(data) == DATA_BYTES and struct.unpack_from("<H", header, 56) == (0xEF53,)
         and struct.unpack_from("<H", header, 58) == (1,), "Clean EXT2 model DATA required")
    shift, = struct.unpack_from("<I", header, 24)
    blocks, = struct.unpack_from("<I", header, 4)
    need(shift in (0, 1, 2) and blocks * (1024 << shift) == DATA_BYTES, "Exact S23e model DATA extent required")
    inode_size, = struct.unpack_from("<H", header, 88)
    features = struct.unpack_from("<III", header, 92)
    return shift, inode_size, features, header[104:120]


def _check_model_data(work, data):
    partition = work / "model-data.ext2"
    partition.write_bytes(data)
    model._run(work, "e2fsck", "-fn", partition)
    marker = model._run(work, "debugfs", "-R", "cat /model-tag", partition)
    need(marker == MARKER, "Exact S23e thermal model DATA marker required")


def _retained_data(work, used, current, replacement):
    need(_same_extent(used, current, 0, model.DATA_OFFSET),
         "Used card MBR, gap and BOOT do not match the pinned current base")
    need(_same_extent(current, replacement, 0, model.BOOT_OFFSET),
         "Current and replacement model card geometry differs")
    need(_same_extent(used, current, DATA_END, model.CARD_BYTES),
         "Used card trailing extent differs from its original base")
    data = _extent(used, model.DATA_OFFSET, DATA_END)
    current_id = _filesystem_id(_extent(current, model.DATA_OFFSET, DATA_END))
    replacement_id = _filesystem_id(_extent(replacement, model.DATA_OFFSET, DATA_END))
    need(_filesystem_id(data) == current_id == replacement_id, "Used and replacement EXT2 model DATA identity differs")
    _check_model_data(work, data)
    return data


def _verify_package_data(work, report):
    card = work / model.IMAGE_NAME
    need(hashlib.sha256(_extent(card, 0, model.SECTOR_BYTES)).hexdigest() == FIXTURE_MBR_SHA256,
         "Exact S23e model MBR required")
    data = _extent(card, model.DATA_OFFSET, DATA_END)
    data_pin = {"offset": model.DATA_OFFSET, "bytes": DATA_BYTES, "sha256": hashlib.sha256(data).hexdigest()}
    if report["schema"] == SCHEMA:
        need(report.get("retained_data") == data_pin, "Recovered DATA differs from its pinned receipt")
    else:
        need(data_pin["sha256"] == FIXTURE_DATA_SHA256, "Pristine DATA differs from the qualified fixture")
    need(_filesystem_id(data) == FIXTURE_EXT2_ID, "Exact S23e model DATA filesystem identity required")
    _check_model_data(work, data)
    return data_pin


def _stage_fit_checker(source, work, resources):
    if source is None:
        return None, ()
    size, digest = model.MODEL_PINS["model_fit_checker"]
    checker = work / "fit_check_sign"
    held = model._capture(source, {"bytes": size, "sha256": digest}, checker, resources)
    checker.chmod(0o700)
    return checker, (held,)


def verify_package(package, receipt_sha256, model_fit_checker=None):
    """Reopen pinned producer or recovered model files without writing to them."""
    return _verify_or_prepare(package, receipt_sha256, model_fit_checker)


def prepare_package(package, receipt_sha256, model_fit_checker, output):
    """Publish the authenticated complete package in a fresh ordinary directory."""
    return _verify_or_prepare(package, receipt_sha256, model_fit_checker, output=output)


def _verify_or_prepare(package, receipt_sha256, model_fit_checker, *, output=None):
    ordinary._require_backend()
    with ExitStack() as resources:
        parent = None
        if output is not None:
            output = ordinary._canonical(output)
            need(not output.exists(), "Select a new ordinary model output directory")
            parent = ordinary._Directory(output.parent)
            resources.callback(parent.close)
            model._owned(parent)
        temporary = Path(resources.enter_context(tempfile.TemporaryDirectory(
            prefix=".s23e-model-", dir=parent.path if parent else None,
        )))
        checker, checker_inputs = _stage_fit_checker(model_fit_checker, temporary, resources)
        work = temporary / "package"
        held, report = _package(package, receipt_sha256, checker, work, resources, allow_recovered=True, verify_only=True)
        data_pin = _verify_package_data(work, report)
        recovered = report["schema"] == SCHEMA
        for item in (*held, *checker_inputs):
            item.check()
        result = {
            "schema": VERIFY_SCHEMA, "state": "signed_qemu_model_media_verified", "board_target": TARGET,
            "package_role": "recovered" if recovered else "producer", "receipt_sha256": receipt_sha256,
            "files": report["files"], "fit": report["fit"], "fit_members": report["fit_members"], "data": data_pin,
            "model_owner_handoff": model_owner_handoff(report["fit_members"]),
            "fit_required_key_verified": True, "data_ext2_read_only_check_passed": True, "model_only": True,
            "device_contact": "none", "network_contact": "none", "resident_loader_admission_verified": False,
            "physical_boot_verified": False, "permits_hardware_publication": False,
        }
        if parent is not None:
            model._publish(parent, output, work, report["files"], report, resources)
            result.update(state="signed_qemu_model_media_copied", output=str(output), output_readback_verified=True)
        return result


def recover(*, current_base, current_receipt_sha256, used_card, replacement_base, replacement_receipt_sha256,
            model_fit_checker=None, output):
    ordinary._require_backend()
    output = ordinary._canonical(output)
    need(not output.exists(), "Select a new ordinary recovery output directory")
    with ExitStack() as resources:
        parent = ordinary._Directory(output.parent)
        resources.callback(parent.close)
        model._owned(parent)
        work = Path(resources.enter_context(tempfile.TemporaryDirectory(prefix=".s23e-recovery-", dir=parent.path)))
        checker, checker_inputs = _stage_fit_checker(model_fit_checker, work, resources)
        current, replacement = work / "current", work / "replacement"
        current_held, old = _package(current_base, current_receipt_sha256, checker, current, resources,
                                     allow_recovered=True)
        recovered_current = old["schema"] == SCHEMA
        if recovered_current:
            _verify_package_data(current, old)
        replacement_held, new = _package(replacement_base, replacement_receipt_sha256, checker, replacement, resources)
        used_held, used = _snapshot_used(used_card, work, resources)
        replacement_card = replacement / model.IMAGE_NAME
        data = _retained_data(work, used, current / model.IMAGE_NAME, replacement_card)
        image = work / model.IMAGE_NAME
        with replacement_card.open("rb") as source, image.open("xb") as target:
            model._copy_extent(source, target, model.DATA_OFFSET)
            target.write(data)
            source.seek(DATA_END)
            model._copy_extent(source, target, model.CARD_BYTES - DATA_END)
        need(_extent(image, model.DATA_OFFSET, DATA_END) == data
             and _same_extent(image, replacement_card, 0, model.DATA_OFFSET)
             and _same_extent(image, replacement_card, DATA_END, model.CARD_BYTES),
             "Complete recovered card extent readback differs")
        for name in model.OUTPUT_FILES[1:]:
            shutil.copyfile(replacement / name, work / name)
        files = {name: model._digest_file(work / name) for name in model.OUTPUT_FILES}
        need(all(files[name] == new["files"][name] for name in model.OUTPUT_FILES[1:]),
             "Replacement loader, key, control or arguments readback differs")
        held = [*current_held, *replacement_held, used_held, *checker_inputs]
        for selected in held:
            selected.check()
        result = {
            "schema": SCHEMA, "state": "signed_qemu_model_data_recovery_prepared", "board_target": TARGET,
            "model_only": True, "fit_required_key_verified": True, "fit": new["fit"], "fit_members": new["fit_members"],
            "files": files, "current_receipt_sha256": current_receipt_sha256,
            "previous_boot_fit": old["fit"], "replacement_base_image": new["files"][model.IMAGE_NAME],
            "required_model_configuration": model.FIT_CONFIGURATION,
            "model_loader_entry": "0x04000000", "model_fit_staging": "0x09000000",
            "model_initrd_and_fdt_high": "0x0e800000",
            "replacement_receipt_sha256": replacement_receipt_sha256,
            "retained_data": {"offset": model.DATA_OFFSET, "bytes": DATA_BYTES, "sha256": hashlib.sha256(data).hexdigest()},
            "used_card": {"bytes": used_held.size, "sha256": used_held.sha},
            "both_signed_fits_reverified": True,
            "used_card_matches_signed_current_boot": True, "replacement_boot_readback_matches": True,
            "retained_ext2_read_only_check_passed": True, "retained_data_byte_identical": True,
            "resident_loader_admission_verified": False, "physical_boot_verified": False,
            "permits_hardware_publication": False, "device_contact": "none", "network_contact": "none",
        }
        if recovered_current:
            result.update(current_base_role="recovered",
                          externally_pinned_current_and_replacement_receipts_verified=True)
        else:
            result["externally_pinned_producer_receipts_verified"] = True
        model._publish(parent, output, work, files, result, resources)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", type=Path, metavar="DIR", help="Verify a producer or recovered model package")
    parser.add_argument("--receipt-sha256", help="Independently retained QEMU-MODEL.json digest for --verify")
    parser.add_argument("--model-fit-checker", type=Path, help="Optional pinned U-Boot host cross-check")
    parser.add_argument("--current-base", type=Path,
                        help="Current pristine or already recovered model package with an independent receipt pin")
    parser.add_argument("--replacement-base", type=Path, help="Original pristine producer model package")
    parser.add_argument("--used-card", type=Path)
    parser.add_argument("--output", type=Path)
    for side in ("current", "replacement"):
        parser.add_argument("--" + side + "-receipt-sha256",
                            help="Expected SHA-256 of the selected QEMU-MODEL.json from independent custody")
    options = vars(parser.parse_args(argv))
    package = options.pop("verify")
    receipt_sha256 = options.pop("receipt_sha256")
    recovery_args = [value for key, value in options.items() if key != "model_fit_checker"]
    if package is not None:
        if receipt_sha256 is None or any(value is not None for value in recovery_args):
            parser.error("--verify requires --receipt-sha256 and takes no recovery options")
    elif receipt_sha256 is not None or any(value is None for value in recovery_args):
        parser.error("recovery requires both base packages and their independent receipt digests, the used card and an output")
    try:
        if package is not None:
            result = verify_package(package, receipt_sha256, options["model_fit_checker"])
        else:
            result = recover(**options)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        state = "qemu_model_media_verification_failed" if package is not None else "qemu_model_data_recovery_failed"
        print(json.dumps({"state": state, "error": str(error),
                          "model_only": True, "device_contact": "none", "permits_hardware_publication": False}))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0
