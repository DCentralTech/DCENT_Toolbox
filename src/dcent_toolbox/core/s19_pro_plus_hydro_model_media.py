# SPDX-License-Identifier: GPL-3.0-only
"""Verify and prepare signed S19 Pro+ Hydro Zynq development model files."""

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from . import s23e_model_layout as layout
from . import s23e_model_media as media
from . import zynq_stock_boot_inputs as stock


TARGET = stock.S19_PRO_PLUS_HYDRO.target
LABEL = "S19 Pro+ Hydro 20230308"
PUBLISHER_HASHBOARDS = ("HHB42601", "HHB42602", "HHB42631")
PUBLISHER_ORIGINAL_PSU = "APW111721a"
PRODUCER_SCHEMA = "dcentos.s19-pro-plus-hydro-20230308-zynq-qemu-signed-idle-sd/v1"
PRODUCER_STATE = "signed_s19_pro_plus_hydro_20230308_qemu_idle_media_prepared"
RESTORE_SCHEMA = "dcentos.s19-pro-plus-hydro-20230308-model-data-copy/v1"
RESTORE_STATE = "s19_pro_plus_hydro_model_data_preserved"
FIT_KEY = "s19-pro-plus-hydro-20230308-qemu-only"
FIT_CONFIGURATION = "s19-pro-plus-hydro-20230308-model"
BOOTARGS = layout.BOOTARGS + " dcent.model=s19-pro-plus-hydro-20230308-idle-v1\n"
MARKER = b"am2-s19pro-plus-hydro 20230308 signed idle management model SD\n"
MBR_SHA = "e287c6097c4e4112ed60939cc9605e24ad90ccef175891b4880db08b3d92c187"
DATA_UUID = "83194263-2026-5000-8000-000000000002"
DATA_FILESYSTEM_ID = (0, 256, (56, 2, 3), bytes.fromhex(DATA_UUID.replace("-", "")))
ROOT_COHORTS = {
    "b19fe77dffe84d0f9a5550e36931937e2781562211ad6ce1b968c207f67b235e": (
        10144346, "historical",
        "9a70c0a963d25116339580964ed9d14f327462ef48dad8178ca4efb74f5b999c",
    ),
    "b6bd81b19d926ed134077f45b22a32a4a96596bbe0ee7c4ac5fb677b7b3e0905": (
        10201040, "current-telemetry",
        "c9f8e09bc2bfdcc1555ded7b0a2e43c6a7a5a2c7b1c3330bbc0792766428a3a9",
    ),
}

ordinary = layout.ordinary
need = layout.need


def _check_data(work, raw, *, name):
    need(media._filesystem_id(raw) == DATA_FILESYSTEM_ID, f"Exact {LABEL} model DATA filesystem identity required")
    part = work / name
    part.write_bytes(raw)
    layout._run(work, "e2fsck", "-fn", part)
    need(layout._run(work, "debugfs", "-R", "cat /model-tag", part) == MARKER,
         f"Exact {LABEL} model DATA marker required")
    return {"offset": layout.DATA_OFFSET, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _read_package(package, receipt_sha, witness, work, resources):
    directory = ordinary._Directory(ordinary._canonical(package))
    resources.callback(directory.close)
    receipt = media._open(directory, layout.RECEIPT_NAME, 65536, resources)
    need(receipt.sha == receipt_sha, "Model receipt differs from its independent SHA-256")
    raw = b"".join(receipt.chunks())
    report = json.loads(raw)
    need(type(report) is dict and raw == ordinary._encoded(report), "Canonical signed model producer receipt required")
    restored = report.get("schema") == RESTORE_SCHEMA
    schema, state = (RESTORE_SCHEMA, RESTORE_STATE) if restored else (PRODUCER_SCHEMA, PRODUCER_STATE)
    need(report.get("schema") == schema and report.get("state") == state and report.get("board_target") == TARGET
         and report.get("required_model_configuration") == FIT_CONFIGURATION
         and report.get("source_bmu") == witness["source_bmu"] and report.get("stock_bundled_root") == witness["bundled_root"]
         and report.get("fit_required_key_verified") is True and report.get("model_only") is True
         and report.get("resident_loader_admission_verified") is False
         and report.get("permits_hardware_publication") is False
         and report.get("device_contact") == report.get("network_contact") == "none",
         f"Exact {LABEL} model package and authenticated stock witness required")
    files = report["files"]
    members = report["fit_members"]
    expected = {name: witness["files"][name] for name in layout.RUNTIME_FILES[:2]}
    root = members["runtime.ext2.gz"]
    root_sha = root["sha256"]
    need(root_sha in ROOT_COHORTS, f"Qualified {LABEL} first-party root required")
    root_bytes, cohort, pristine_data = ROOT_COHORTS[root_sha]
    expected["runtime.ext2.gz"] = {"bytes": root_bytes, "sha256": root_sha}
    need(members == expected, f"Signed {LABEL} kernel, DTB or first-party root differs")
    names = set(layout.OUTPUT_FILES) | {layout.RECEIPT_NAME}
    need(set(os.listdir(directory.fd)) == names and type(files) is dict and set(files) == set(layout.OUTPUT_FILES),
         "Exact model package roles required")
    held = [receipt]
    for name, limit in media.LIMITS.items():
        pin = files[name]
        need(type(pin) is dict and type(pin.get("bytes")) is int and 0 < pin["bytes"] <= limit
             and isinstance(pin.get("sha256"), str) and re.fullmatch(r"[a-f0-9]{64}", pin["sha256"]),
             f"Bounded model package pin required for {name}")
        held.append(layout._capture(directory.path / name, pin, work / name, resources))
    card = work / layout.IMAGE_NAME
    need(files[layout.IMAGE_NAME]["bytes"] == layout.CARD_BYTES
         and hashlib.sha256(media._extent(card, 0, layout.SECTOR_BYTES)).hexdigest() == MBR_SHA,
         "Exact 128 MiB model card and MBR required")
    need((work / "BOOTARGS.txt").read_text() == BOOTARGS, f"Exact {LABEL} boot arguments required")
    media._verify_fit(work, None, report, configuration_name=FIT_CONFIGURATION, key_name=FIT_KEY, fit_label=LABEL)
    data = _check_data(work, media._extent(card, layout.DATA_OFFSET, media.DATA_END), name="verified-data.ext2")
    if restored:
        need(data == report.get("retained_data") and re.fullmatch(r"[a-f0-9]{64}", report["source_receipt_sha256"]),
             "Model restoration DATA or original receipt witness differs")
    else:
        need(data["sha256"] == pristine_data, f"Exact pristine {LABEL} model DATA required")
    directory.check()
    need(set(os.listdir(directory.fd)) == names, "Model package inventory changed during verification")
    return held, report, data, cohort


def _preserve_used_data(used_card, work, report, receipt_sha, resources):
    selected, used = media._snapshot_used(used_card, work, resources, label=LABEL)
    card = work / layout.IMAGE_NAME
    need(media._same_extent(used, card, 0, layout.DATA_OFFSET)
         and media._same_extent(used, card, media.DATA_END, layout.CARD_BYTES),
         "Used card BOOT, partition table or trailing extent differs from the verified model package")
    raw = media._extent(used, layout.DATA_OFFSET, media.DATA_END)
    data = _check_data(work, raw, name="retained-data.ext2")
    with card.open("r+b") as stream:
        stream.seek(layout.DATA_OFFSET)
        stream.write(raw)
    need(media._same_extent(used, card, 0, layout.CARD_BYTES), "Used card copy differs after complete write readback")
    files = {**report["files"], layout.IMAGE_NAME: layout._digest_file(card)}
    updated = {**report, "schema": RESTORE_SCHEMA, "state": RESTORE_STATE, "source_receipt_sha256": receipt_sha,
               "files": files, "retained_data": data}
    return selected, updated, data


def verify_or_prepare(package: Path, receipt_sha256: str, stock_bmu: Path, stock_inputs: Path,
                      *, output: Path | None = None, used_card: Path | None = None) -> dict:
    """Copy a verified signed model package, optionally carrying its own ordinary used DATA."""
    ordinary._require_backend()
    need(re.fullmatch(r"[a-f0-9]{64}", receipt_sha256), "An independently retained model receipt SHA-256 is required")
    need(output is not None or used_card is None, "Used DATA requires an ordinary preparation output directory")
    witness = stock.process_stock_boot_inputs(TARGET, stock_bmu, "verify", stock_inputs)["receipt"]
    with ExitStack() as resources:
        parent = None
        if output is not None:
            output = ordinary._canonical(output)
            need(not output.exists(), "Choose a new ordinary model output directory")
            parent = ordinary._Directory(output.parent)
            resources.callback(parent.close)
            layout._owned(parent)
        work = Path(resources.enter_context(TemporaryDirectory(prefix=".s19-pro-plus-hydro-", dir=parent.path if parent else None)))
        held, report, data, cohort = _read_package(package, receipt_sha256, witness, work, resources)
        if used_card is not None:
            selected, report, data = _preserve_used_data(used_card, work, report, receipt_sha256, resources)
            held.append(selected)
        for item in held:
            item.check()
        result = {
            "schema": "dcentos.s19-pro-plus-hydro-20230308-model-verification/v1", "board_target": TARGET,
            "state": "signed_qemu_model_media_verified", "receipt_sha256": receipt_sha256, "source_bmu": witness["source_bmu"],
            "files": report["files"], "fit": report["fit"], "data": data, "fit_required_key_verified": True,
            "runtime_cohort": cohort,
            "model_only": True, "physical_boot_verified": False, "resident_loader_admission_verified": False,
            "permits_hardware_publication": False, "device_contact": "none", "network_contact": "none",
        }
        if parent is not None:
            layout._publish(parent, output, work, report["files"], report, resources)
            result.update(state="signed_qemu_model_media_copied", output=str(output), output_readback_verified=True,
                          retained_used_data=used_card is not None,
                          published_receipt_sha256=hashlib.sha256(ordinary._encoded(report)).hexdigest())
        return result
