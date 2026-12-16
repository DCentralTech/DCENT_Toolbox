# SPDX-License-Identifier: GPL-3.0-only
"""Verify, prepare and recover signed Zynq idle model media."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from uuid import NAMESPACE_URL, UUID, uuid5

from . import s23e_model_layout as layout
from . import s23e_model_media as media
from . import s21e_xp_h6_model as h6
from . import s19j_xp_zynq_reference as s19j_xp
from .s19kpro_dashed_reference import ZYNQ_TARGET as S19K_DASHED_TARGET
from .s19kpro_zynq_reference import CONTROLLER_SOURCE as S19K_PRO_SOURCE, PROFILES as S19K_PRO_REFERENCES
from .s21_hydro_hv_model import MODELS as HYDRO_HV_MODELS, STATE as HYDRO_HV_STATE
from .t21_hashboard_reference import ZYNQ_RUNTIME as _T21_REFERENCE_RUNTIME
from .t21_hashboard_reference import ZYNQ_TARGET as T21_REFERENCE_TARGET
from .t21_hashboard_reference import model_reference as t21_model_reference
from .zynq_stock_boot_inputs import S19_NOPIC_STOCK_INPUTS, S21E_HYDRO, T21

PROFILES = {**{profile.target: profile for profile in S19_NOPIC_STOCK_INPUTS}, **S19K_PRO_REFERENCES}
T21_PROFILES = {T21.target: T21, T21_REFERENCE_TARGET: replace(T21, target=T21_REFERENCE_TARGET)}
MODEL_PROFILES = {
    **PROFILES, **T21_PROFILES, S21E_HYDRO.target: S21E_HYDRO, h6.TARGET: h6.JANUARY.stock,
    s19j_xp.TARGET: replace(s19j_xp.STOCK, target=s19j_xp.TARGET),
    **{target: model.releases[0] for target, model in HYDRO_HV_MODELS.items()},
}
ordinary = layout.ordinary
need = layout.need
_S19J_KERNEL = {"bytes": 4057256, "sha256": "7ba167dad6c3186630905eb94a4a54e5d2ee61321cca408ef8a761608a97316b"}
_S19K_PRO_KERNEL = {"bytes": 4057256, "sha256": "889b5b7c6db23a199e5378bca3a67f1d1cfdef9b9034afa72e14e0888f2e1c5a"}
_T21_KERNEL = {"bytes": 4057248, "sha256": "8f1290e1d54566ad15e1b449cbebe1db8310fd91b0c507ce80fbb44320d483b8"}
_T21_RUNTIME = {"bytes": 10201112, "sha256": "76a500f9262ba41d575d5bb480451996e18020d3bf9482a615bef099b0269753"}
_T21_TOPOLOGY_SHA256 = "691d8cc4bc4ac5514a1dffbd3bb564a3a3d037a74ff8e3f57345a5f92dbf06bc"
_S21E_MODEL_NAME = "s21e-hydro-fr142"
_S21E_MODEL_STATE = "signed_s21e_hydro_fr142_qemu"
_S21E_KERNEL = {"bytes": 4057256, "sha256": "87ffbbbd34f72a0f16f00e2d77dc4c1ea3eade4c4988b5ad5f7b87ccda2081bb"}
_S21E_TOPOLOGY_SHA256 = "4428f1bc173a4f9bb1d3440cd29f89223f53b0b29dc7c275f44bbf4915818306"
_S21E_DATA_UUID = UUID("83217080-2026-5000-8000-000000000002").bytes
_S21E_DATA_MARKER = b"am2-s21e-hydro FR-1.42 signed idle management model SD\n"
_STOCK_DTB = {"bytes": 8014, "sha256": "47e56969ce80ae9b1374aea555bf49d3c47637c6207ee33d70a20e7f214e45c0"}
_RECOVERY_SCHEMA = "dcentos.s19-nopic-zynq-qemu-model-data-recovery/v1"
_RECOVERY_STATE = "signed_s19_nopic_qemu_data_recovery_prepared"
_MODEL_MBR_SHA256 = "e287c6097c4e4112ed60939cc9605e24ad90ccef175891b4880db08b3d92c187"


def model_state_prefix(board_target):
    if board_target == s19j_xp.TARGET:
        return s19j_xp.STATE
    if board_target == h6.TARGET:
        return h6.STATE
    if board_target in HYDRO_HV_MODELS:
        return HYDRO_HV_STATE
    if board_target == S21E_HYDRO.target:
        return _S21E_MODEL_STATE
    return "signed_t21_zynq_qemu" if board_target in T21_PROFILES else "signed_s19_nopic_qemu"


def _model_name(profile):
    if profile.target == h6.TARGET:
        return h6.stock_release(profile.source_pin).name
    if profile.target in HYDRO_HV_MODELS:
        return HYDRO_HV_MODELS[profile.target].name
    return _S21E_MODEL_NAME if profile.target == S21E_HYDRO.target else profile.target.removeprefix("am2-")


def _recovery_identity(profile):
    if profile.target == h6.TARGET:
        return "dcentos.s21e-xp-hydro-h6-zynq-qemu-model-data-recovery/v1", h6.STATE + "_data_recovery_prepared"
    if profile.target in HYDRO_HV_MODELS:
        return f"dcentos.{_model_name(profile)}-zynq-qemu-model-data-recovery/v1", HYDRO_HV_STATE + "_data_recovery_prepared"
    if profile.target == S21E_HYDRO.target:
        return f"dcentos.{_S21E_MODEL_NAME}-zynq-qemu-model-data-recovery/v1", _S21E_MODEL_STATE + "_data_recovery_prepared"
    if profile.target in T21_PROFILES:
        return "dcentos.t21-zynq-qemu-model-data-recovery/v1", "signed_t21_zynq_qemu_data_recovery_prepared"
    return _RECOVERY_SCHEMA, _RECOVERY_STATE


def _digest_pin(digest):
    return isinstance(digest, str) and re.fullmatch(r"[a-f0-9]{64}", digest) is not None


def _receipt_profile(profile, report):
    return h6.stock_release(report.get("source_bmu")).stock if profile.target == h6.TARGET else profile


def _valid_recovered_data(report, h6_release):
    migration = report.get("data_identity_migration")
    if migration is None:
        return report.get("retained_data_byte_identical") is True
    return (
        h6_release is not None and report.get("retained_data_byte_identical") is False
        and isinstance(migration, dict)
        and migration.get("replacement_data_uuid") == str(h6_release.data_uuid)
        and migration.get("source_data_uuid") in {
            str(peer.data_uuid) for peer in h6.RELEASES if peer != h6_release
        }
        and _digest_pin(migration.get("source_data_sha256"))
    )


def _package_roles(report, profile, *, allow_recovered):
    h6_release = h6.stock_release(profile.source_pin) if profile.target == h6.TARGET else None
    name = _model_name(profile)
    configuration = name + "-model"
    recovery_schema, recovery_state = _recovery_identity(profile)
    recovered = report.get("schema") == recovery_schema
    if recovered:
        need(allow_recovered, "Choose an original signed Zynq producer package for replacement BOOT")
        need(report.get("state") == recovery_state and report.get("physical_boot_verified") is False
             and _valid_recovered_data(report, h6_release)
             and all(_digest_pin(report.get(field)) for field in ("current_receipt_sha256", "replacement_receipt_sha256")),
             "Exact completed Zynq model recovery receipt required")
    else:
        state = h6_release.producer_state if h6_release else model_state_prefix(profile.target) + "_idle_media_prepared"
        need(report.get("schema") == f"dcentos.{name}-zynq-qemu-signed-idle-sd/v1"
             and report.get("state") == state,
             "Exact signed Zynq idle model producer required")
    need(report.get("board_target") == profile.target
         and report.get("stock_bundled_root") == "s21-hyd"
         and report.get("required_model_configuration") == configuration
         and report.get("fit_required_key_verified") is True
         and report.get("model_only") is True and report.get("permits_hardware_publication") is False
         and report.get("resident_loader_admission_verified") is False
         and report.get("device_contact") == report.get("network_contact") == "none",
         "Exact signed Zynq model and stock identity required")
    hydro_hv = HYDRO_HV_MODELS.get(profile.target)
    description = None
    if hydro_hv:
        description = hydro_hv.required_description(report.get("source_bmu"), report["fit"]["sha256"])
    else:
        need(report.get("source_bmu") == profile.source_pin, "Exact signed Zynq model and stock identity required")
    reference = S19K_PRO_REFERENCES.get(profile.target)
    evidence = reference.evidence if reference else None
    if profile.target == s19j_xp.TARGET:
        evidence = s19j_xp.model_reference()
    if profile.target == T21_REFERENCE_TARGET:
        evidence = t21_model_reference(T21.target)
    need(report.get("model_reference") == evidence,
         "Exact controller input provenance and model reference required")
    if profile.target == S19K_DASHED_TARGET:
        source = S19K_PRO_SOURCE
        merge = source.merge
        witness = source.nopic_variant
        need(report.get("selected_inner_bmu") == {
            **merge.pin, "board_label": merge.board_label, "offset": merge.inner_offset, "variant": source.subtype,
        } and report.get("nopic_variant_evidence") == {
            "stock_hashboard_selectors": list(witness.hashboard_ids),
            "stock_topology_sha256": witness.topology_sha256,
            "signed_minerfs_sha256": witness.minerfs_sha256,
            "original_psu_from_publisher": witness.original_psu_from_publisher,
        }, "Exact authenticated S19k Pro Zynq stock member and topology required")
    members = report.get("fit_members")
    kernel = _S19K_PRO_KERNEL if profile == S19K_PRO_SOURCE or reference else _S19J_KERNEL
    if profile.target == s19j_xp.TARGET:
        kernel = s19j_xp.KERNEL
        merge = s19j_xp.STOCK.merge
        need(report.get("selected_inner_bmu") == {
            **merge.pin, "board_label": merge.board_label, "offset": merge.inner_offset, "variant": s19j_xp.STOCK.subtype,
        } and hashlib.sha256(ordinary._encoded(report.get("stock_hashboard_topology"))).hexdigest() == s19j_xp.STOCK_ROSTER_PIN,
            "Exact authenticated February 2025 S19j XP Zynq member and plain stock topology required")
    if profile.target in T21_PROFILES:
        kernel = _T21_KERNEL
        member = {**T21.merge.pin, "board_label": T21.merge.board_label,
                  "offset": T21.merge.inner_offset, "variant": T21.subtype}
        need(report.get("selected_inner_bmu") == member
             and hashlib.sha256(ordinary._encoded(report.get("t21_stock_topology"))).hexdigest() == _T21_TOPOLOGY_SHA256,
             "Exact authenticated T21 Zynq stock member and topology required")
    if profile.target == S21E_HYDRO.target:
        kernel = _S21E_KERNEL
        # The two retained FR-1.42 model receipts predate the stock topology witness.
        if "stock_hashboard_topology" in report:
            topology = ordinary._encoded(report["stock_hashboard_topology"])
            need(hashlib.sha256(topology).hexdigest() == _S21E_TOPOLOGY_SHA256,
                 "Exact authenticated FR-1.42 stock topology required")
    if hydro_hv:
        kernel = {"bytes": 4057256, "sha256": hydro_hv.kernel_sha256}
    if h6_release:
        kernel = {"bytes": 4057256, "sha256": h6_release.kernel_sha256}
        description = h6.FIT_DESCRIPTION
    need(type(members) is dict and set(members) == set(layout.RUNTIME_FILES[:3])
         and members["stock-kernel.zImage"] == kernel and members["devicetree.dtb"] == _STOCK_DTB,
         "Exact authenticated stock FIT kernel and device tree required")
    if profile.target == s19j_xp.TARGET:
        need(members["runtime.ext2.gz"] == s19j_xp.RUNTIME, "Exact S19j XP BHB56804- signed management runtime required")
    if profile.target in T21_PROFILES:
        expected = _T21_REFERENCE_RUNTIME if profile.target == T21_REFERENCE_TARGET else _T21_RUNTIME
        need(members["runtime.ext2.gz"] == expected, "Exact T21 Zynq signed management runtime required")
    if reference:
        need(members["runtime.ext2.gz"] == reference.runtime, "Exact per-hashboard S19k Pro signed runtime required")
    files = report["files"]
    need(type(files) is dict and set(files) == set(layout.OUTPUT_FILES),
         "Exact Zynq package members and 128 MiB card required")
    for role, pin in files.items():
        need(type(pin) is dict and set(pin) == {"bytes", "sha256"} and type(pin["bytes"]) is int
             and 0 < pin["bytes"] <= media.LIMITS[role] and _digest_pin(pin["sha256"]), f"Invalid model pin for {role}")
    need(files[layout.IMAGE_NAME]["bytes"] == layout.CARD_BYTES, "Exact 128 MiB Zynq model card required")
    return files, configuration, name + "-qemu-only", recovered, description


def _check_data(work, data, profile, filename):
    marker = f"{profile.target} signed idle management model SD\n".encode()
    if profile.target == S21E_HYDRO.target:
        data_uuid, marker = _S21E_DATA_UUID, _S21E_DATA_MARKER
    elif profile.target == h6.TARGET:
        release = h6.stock_release(profile.source_pin)
        data_uuid, marker = release.data_uuid.bytes, release.marker
    elif hydro_hv := HYDRO_HV_MODELS.get(profile.target):
        data_uuid = hydro_hv.data_uuid.bytes
    else:
        name = _model_name(profile)
        data_uuid = uuid5(NAMESPACE_URL, f"https://d-central.tech/dcent-os/models/{name}/data").bytes
    try:
        filesystem = media._filesystem_id(data)
    except ValueError as error:
        raise ValueError("Clean and complete Zynq EXT2 model DATA required") from error
    need(filesystem == (0, 256, (56, 2, 3), data_uuid),
         "Exact Zynq model DATA filesystem identity required")
    partition = work / filename
    partition.write_bytes(data)
    layout._run(work, "e2fsck", "-fn", partition)
    need(layout._run(work, "debugfs", "-R", "cat /model-tag", partition) == marker,
         "Exact Zynq model DATA marker required")
    return {"offset": layout.DATA_OFFSET, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _stage_package(package, receipt_sha256, profile, scratch, resources, *, allow_recovered=True, require_data=False):
    need(_digest_pin(receipt_sha256), "An independently retained model receipt SHA-256 is required")
    source = ordinary._Directory(ordinary._canonical(package))
    resources.callback(source.close)
    roster = {*layout.OUTPUT_FILES, layout.RECEIPT_NAME}
    need(set(os.listdir(source.fd)) == roster, "Exact Zynq model package namespace required")
    receipt = media._open(source, layout.RECEIPT_NAME, 65536, resources)
    need(receipt.sha == receipt_sha256, "Selected model receipt differs from the independently supplied SHA-256")
    body = b"".join(receipt.chunks())
    report = json.loads(body)
    need(type(report) is dict and body == ordinary._encoded(report), "Canonical Zynq model receipt required")
    profile = _receipt_profile(profile, report)
    files, configuration, key, recovered, description = _package_roles(report, profile, allow_recovered=allow_recovered)

    scratch.mkdir()
    stage = ordinary._Directory(scratch)
    resources.callback(stage.close)
    selected = [source, receipt]
    for name, expected in files.items():
        item = media._open(source, name, media.LIMITS[name], resources)
        need({"bytes": item.size, "sha256": item.sha} == expected, f"Model input differs for {name}")
        ordinary._write(stage, name, item.chunks())
        item.check()
        need(layout._digest_file(scratch / name) == expected, f"Staged readback differs for {name}")
        selected.append(item)
    expected_args = (layout.BOOTARGS + f" dcent.model={_model_name(profile)}-idle-v1\n").encode()
    need((scratch / "BOOTARGS.txt").read_bytes() == expected_args, "Exact Zynq kernel arguments required")
    media._verify_fit(
        scratch, None, report, configuration_name=configuration, key_name=key, fit_label="Zynq",
        required_description=description,
    )
    if require_data or recovered:
        card = scratch / layout.IMAGE_NAME
        need(hashlib.sha256(media._extent(card, 0, layout.SECTOR_BYTES)).hexdigest() == _MODEL_MBR_SHA256,
             "Exact Zynq model partition table required")
        raw_data = media._extent(card, layout.DATA_OFFSET, media.DATA_END)
        pin = _check_data(scratch, raw_data, profile, "verified-data.ext2")
        need(not recovered or report.get("retained_data") == pin, "Recovered Zynq DATA differs from its receipt")
    source.check()
    need(set(os.listdir(source.fd)) == roster, "Zynq package namespace changed during verification")
    return selected, report


def process_package(board_target, package, receipt_sha256, *, output=None):
    """Authenticate the retained FIT, control key and all ordinary media bytes."""
    ordinary._require_backend()
    profile = MODEL_PROFILES[board_target]
    with ExitStack() as resources:
        parent = None
        if output is not None:
            output = ordinary._canonical(output)
            parent = ordinary._Directory(output.parent)
            resources.callback(parent.close)
            layout._owned(parent)
            need(not output.exists(), "Choose a new ordinary model output directory")
        work = Path(resources.enter_context(TemporaryDirectory(prefix=".dcent-zynq-model-", dir=parent.path if parent else None)))
        scratch = work / "package"
        selected, report = _stage_package(
            package, receipt_sha256, profile, scratch, resources,
            allow_recovered=board_target != s19j_xp.TARGET,
            require_data=board_target in T21_PROFILES or board_target in S19K_PRO_REFERENCES
            or board_target in HYDRO_HV_MODELS or board_target in (S21E_HYDRO.target, h6.TARGET, s19j_xp.TARGET),
        )
        for item in selected:
            item.check()
        files = report["files"]
        if parent:
            layout._publish(parent, output, scratch, files, report, resources)
    state = model_state_prefix(board_target) + ("_media_verified" if output is None else "_media_prepared")
    result = {"state": state,
              "board_target": board_target, "receipt_sha256": receipt_sha256, "fit_required_key_verified": True,
              "sources": files, "output": str(output) if output is not None else None, "model_only": True,
              "permits_hardware_publication": False, "device_contact": "none", "network_contact": "none"}
    if report["schema"] == _recovery_identity(profile)[0]:
        result.update(package_role="recovered", retained_data=report["retained_data"])
        if "data_identity_migration" in report:
            result["data_identity_migration"] = report["data_identity_migration"]
    if "model_reference" in report:
        result["model_reference"] = report["model_reference"]
    return result


def recover_package(board_target, *, current_package, current_receipt_sha256, replacement_package,
                    replacement_receipt_sha256, used_card, output):
    """Publish replacement signed BOOT and retain every byte of exact used model DATA."""
    need(board_target != s19j_xp.TARGET, "The S19j XP reference supports verified copies of producer media")
    ordinary._require_backend()
    profile = MODEL_PROFILES[board_target]
    output = ordinary._canonical(output)
    need(not output.exists(), "Choose a new ordinary model recovery output directory")
    with ExitStack() as resources:
        parent = ordinary._Directory(output.parent)
        resources.callback(parent.close)
        layout._owned(parent)
        work = Path(resources.enter_context(TemporaryDirectory(prefix=".dcent-zynq-model-recovery-", dir=parent.path)))
        current, replacement = work / "current", work / "replacement"
        current_inputs, old = _stage_package(current_package, current_receipt_sha256, profile, current, resources,
                                             require_data=True)
        replacement_inputs, fresh = _stage_package(replacement_package, replacement_receipt_sha256, profile,
                                                    replacement, resources, allow_recovered=False, require_data=True)
        used_input, used = media._snapshot_used(used_card, work, resources, label="Zynq")
        previous = current / layout.IMAGE_NAME
        card = replacement / layout.IMAGE_NAME
        need(media._same_extent(used, previous, 0, layout.DATA_OFFSET),
             "Used Zynq card does not match the verified current MBR, gap and signed BOOT")
        need(media._same_extent(used, previous, media.DATA_END, layout.CARD_BYTES),
             "Used Zynq card has a changed trailing extent")
        need(media._same_extent(previous, card, 0, layout.BOOT_OFFSET),
             "Replacement Zynq card layout differs from the verified current package")
        data = media._extent(used, layout.DATA_OFFSET, media.DATA_END)
        current_profile = _receipt_profile(profile, old)
        replacement_profile = _receipt_profile(profile, fresh)
        data_pin = _check_data(work, data, current_profile, "retained-data.ext2")
        migration = None
        if board_target == h6.TARGET and current_profile != replacement_profile:
            data, migration = h6.migrate_data(
                work, data, work / "retained-data.ext2",
                h6.stock_release(current_profile.source_pin), h6.stock_release(replacement_profile.source_pin),
            )
            data_pin = _check_data(work, data, replacement_profile, "migrated-data.ext2")
        result_card = work / layout.IMAGE_NAME
        with card.open("rb") as source, result_card.open("xb") as target:
            layout._copy_extent(source, target, layout.DATA_OFFSET)
            target.write(data)
            source.seek(media.DATA_END)
            layout._copy_extent(source, target, layout.CARD_BYTES - media.DATA_END)
        need(media._extent(result_card, layout.DATA_OFFSET, media.DATA_END) == data
             and media._same_extent(result_card, card, 0, layout.DATA_OFFSET)
             and media._same_extent(result_card, card, media.DATA_END, layout.CARD_BYTES),
             "Complete Zynq recovery card extent readback differs")
        result_card.rename(card)
        files = {**fresh["files"], layout.IMAGE_NAME: layout._digest_file(card)}
        recovery_schema, recovery_state = _recovery_identity(profile)
        report = {**fresh, "schema": recovery_schema, "state": recovery_state, "files": files,
                  "current_receipt_sha256": current_receipt_sha256, "replacement_receipt_sha256": replacement_receipt_sha256,
                  "previous_boot_fit": old["fit"], "used_card": {"bytes": used_input.size, "sha256": used_input.sha},
                  "retained_data": data_pin, "retained_data_byte_identical": migration is None, "physical_boot_verified": False}
        if migration is not None:
            report["data_identity_migration"] = migration
        for item in (*current_inputs, *replacement_inputs, used_input):
            item.check()
        layout._publish(parent, output, replacement, files, report, resources)
    return {**report, "output": str(output), "output_readback_verified": True,
            "published_receipt_sha256": hashlib.sha256(ordinary._encoded(report)).hexdigest()}
