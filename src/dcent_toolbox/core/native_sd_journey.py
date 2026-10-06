# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Local native SD image preparation through the reviewed independent readers."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import bm1391_sd_media, c43_native_image
from .native_sd_image import _open_regular, _regular, _unique

LEGACY_MODELS = {"S9 SE (C43)": "am1-s9se", "S9k (C43)": "am1-s9k",
          "S15 (BM1391)": "am1-s15", "T15 (BM1391)": "am1-t15"}
ZYNQ_MODELS = {"S9i": "am1-s9i", "S9j": "am1-s9j", "S17 / S17 Pro": "am2-s17p",
               "S17+": "am2-s17plus", "T17": "am2-t17", "T17+": "am2-t17plus",
               "S19 Pro": "am2-s19pro"}
MODELS = {**LEGACY_MODELS, **ZYNQ_MODELS}
ACTIONS = ("inspect", "prepare", "update", "recovery-copy")
SCHEMA = "dcentos.native_sd_file_journey.v1"


def _reader(target):
    if target in ("am1-s9se", "am1-s9k"):
        return c43_native_image.validate_native_c43_image, c43_native_image.prepare_c43_media
    if target in ("am1-s15", "am1-t15"):
        return bm1391_sd_media.validate_bm1391_image, bm1391_sd_media.prepare_bm1391_media
    if target in ZYNQ_MODELS.values():
        from .zynq_native_sd_card import validate_zynq_native_card
        from .zynq_native_sd_prepare import prepare_zynq_native_media
        return validate_zynq_native_card, prepare_zynq_native_media
    raise ValueError("Choose an exact supported native SD image target")


def _path(value, label):
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise ValueError(f"{label} is required")
    path = Path(value).absolute()
    if path != path.resolve():
        raise ValueError(f"{label} must be a direct canonical path")
    return str(path)


def selection(*, board_target, action, image, output=None, current_image=None):
    """Normalize form choices without reading image contents or creating files."""
    _reader(board_target)
    if action not in ACTIONS:
        raise ValueError("Choose inspect, prepare, update or recovery-copy")
    if action != "update" and current_image:
        raise ValueError("A current image snapshot is used only for update")
    if action == "inspect" and output:
        raise ValueError("Inspect does not use an output folder")
    return {"board_target": board_target, "action": action, "image": _path(image, "Candidate image"),
            "output": _path(output, "New output folder") if action != "inspect" else None,
            "current_image": _path(current_image, "Current image snapshot") if action == "update" else None}


def _inspect(chosen):
    _, prepare = _reader(chosen["board_target"])
    result = prepare(Path(chosen["image"]), chosen["board_target"],
                     operation="recovery" if chosen["action"] == "recovery-copy" else
                     "update" if chosen["action"] == "update" else "prepare",
                     current_image=Path(chosen["current_image"]) if chosen["current_image"] else None)
    if not result["qualified_full_candidate"] or (
        result["current_image"] is not None and not result["current_image"]["qualified_full_candidate"]
    ):
        raise ValueError("Complete reviewed boot, runtime and root image required")
    return result


def plan_native_sd(**request):
    """Observe complete candidate/current identities; there is no physical writer."""
    chosen = selection(**request)
    if chosen["output"]:
        destination = Path(chosen["output"])
        if destination.exists() or not destination.parent.is_dir():
            raise ValueError("Choose a new output folder under an existing parent")
        for source in (chosen["image"], chosen["current_image"]):
            if source:
                path = Path(source)
                directory = path if path.is_dir() else path.parent
                if destination == directory or directory in destination.parents:
                    raise ValueError("Output must be outside the original image folders")
    return {"schema": SCHEMA, "selection": chosen, "inspection": _inspect(chosen)}


def _small_file(path):
    """Use the existing bounded regular-file opener and retain its handle identity."""
    before = _regular(path, 1024**2)
    with _open_regular(path, before) as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(1024**2 + 1)
        after = os.fstat(stream.fileno())
    if len(raw) > 1024**2 or not os.path.samestat(after, path.lstat()) or any(
        getattr(opened, key) != getattr(after, key)
        for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    ):
        raise ValueError("Image metadata changed while reading")
    return raw


def _check_output(plan, result, candidate_manifest):
    chosen, expected = plan["selection"], plan["inspection"]
    directory = Path(chosen["output"])
    image = directory / Path(expected["image_path"]).name
    manifest = Path(str(image) + ".manifest.json")
    receipt = directory / "toolbox-preparation.json"
    if set(p.name for p in directory.iterdir()) != {image.name, manifest.name, receipt.name}:
        raise ValueError("Complete three-file prepared image folder required")
    validate, _ = _reader(chosen["board_target"])
    current = expected["current_image"]
    observed = validate(image, chosen["board_target"], current_snapshot=current is not None)
    partitions = expected["partition_sha256"][:-1] + (current or expected)["partition_sha256"][-1:]
    if observed["partition_sha256"] != partitions or observed["image_sha256"] != result["output_image_sha256"]:
        raise ValueError("Prepared boot/root/data bytes differ from the reviewed inputs")
    expected_manifest = candidate_manifest
    if current:
        record = json.loads(candidate_manifest, object_pairs_hook=_unique)
        record["artifacts"]["data.ext4"] = {"bytes": 67108864, "sha256": current["partition_sha256"][-1]}
        if chosen["board_target"] in ZYNQ_MODELS.values():
            record["partitions"][-1] = dict(record["artifacts"]["data.ext4"])
        record["image_sha256"] = result["output_image_sha256"]
        record["sd_update"] = {"template_manifest_sha256": expected["manifest_sha256"],
                               "current_snapshot_sha256": current["image_sha256"], "data_preserved_byte_exact": True}
        expected_manifest = (json.dumps(record, indent=2) + "\n").encode()
    if _small_file(manifest) != expected_manifest:
        raise ValueError("Prepared manifest differs from the exact requested operation")
    # The unchanged consumers write this JSON in text mode on the host OS.
    expected_receipt = (json.dumps(result, indent=2) + "\n").replace("\n", os.linesep).encode()
    if _small_file(receipt) != expected_receipt:
        raise ValueError("Prepared image receipt changed")
    return observed


def execute_native_sd(plan, *, fault=None):
    """Repeat review and preserve both old inputs and exact resulting file bytes."""
    if not isinstance(plan, dict) or set(plan) != {"schema", "selection", "inspection"} or plan["schema"] != SCHEMA:
        raise ValueError("Review the local SD image selection before continuing")

    def checkpoint(name):
        if fault:
            fault(name)

    checkpoint("before_prepare")
    if plan_native_sd(**plan["selection"]) != plan:
        raise ValueError("Image or manifest changed since review; inspect again")
    chosen, expected = plan["selection"], plan["inspection"]
    if chosen["action"] == "inspect":
        return expected
    candidate_manifest = _small_file(Path(expected["manifest_path"]))
    if hashlib.sha256(candidate_manifest).hexdigest() != expected["manifest_sha256"]:
        raise ValueError("Candidate manifest changed before preparation")
    _, prepare = _reader(chosen["board_target"])
    result = prepare(Path(chosen["image"]), chosen["board_target"], output=Path(chosen["output"]),
                     operation=expected["operation"],
                     current_image=Path(chosen["current_image"]) if chosen["current_image"] else None)
    checkpoint("prepared")
    if _inspect(chosen) != expected:
        raise ValueError("Input image or manifest changed during preparation")
    _check_output(plan, result, candidate_manifest)
    checkpoint("output_verified")
    if _inspect(chosen) != expected:
        raise ValueError("Input image or manifest changed before completion")
    _check_output(plan, result, candidate_manifest)
    return result


def describe_plan(plan):
    chosen, observed = plan["selection"], plan["inspection"]
    lines = [f"Local native SD image: {chosen['board_target']}", f"Action: {chosen['action']}",
             f"Candidate: {observed['image_path']}"]
    if chosen["current_image"]:
        lines += [f"Current offline snapshot: {observed['current_image']['image_path']}",
                  "The complete 64 MiB data partition will be preserved byte-for-byte."]
    if chosen["output"]:
        lines.append(f"New host folder: {chosen['output']}")
    if chosen["action"] == "recovery-copy":
        lines.append("Recovery copy creates the selected fresh image with empty data; it does not restore earlier user data.")
    lines += ["Image and manifest identities are read automatically and checked again before completion.",
              "This action only prepares host files. No physical card is written and no miner is contacted.",
              "Boot qualification and release authentication remain separate."]
    return "\n".join(lines)
