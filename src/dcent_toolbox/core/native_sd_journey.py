# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Local native SD image preparation through the reviewed independent readers."""
from __future__ import annotations

import hashlib
import json
import os
import shlex
from pathlib import Path

from . import bm1391_sd_media, c43_native_image, current_sd_install, current_sd_copy
from . import current_sd_update, current_sd_update_prepare
from .native_sd_image import _open_regular, _regular, _unique

LEGACY_MODELS = {"S9 SE (C43)": "am1-s9se", "S9k (C43)": "am1-s9k",
          "S15 (BM1391)": "am1-s15", "T15 (BM1391)": "am1-t15"}
ZYNQ_MODELS = {"S9i": "am1-s9i", "S9j": "am1-s9j", "S17 / S17 Pro": "am2-s17p",
               "S17+": "am2-s17plus", "T17": "am2-t17", "T17+": "am2-t17plus",
               "S19 Pro": "am2-s19pro"}
CURRENT_ONLY_MODELS = {"S9": "am1-s9", "S17e (BM1396)": "am2-s17e", "T17e (BM1396)": "am2-t17e",
                       "S19j Pro (AM2)": "am2-s19j", "S19 (BM1398)": "am2-s19",
                       "S19a (BM1398)": "am2-s19a", "S19+ (BM1398)": "am2-s19plus",
                       "T19 (BM1398)": "am2-t19"}
MODELS = {**LEGACY_MODELS, **ZYNQ_MODELS, **CURRENT_ONLY_MODELS}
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


def selection(*, board_target, action, image, output=None, current_image=None,
              release_version=None, release_channel="beta", resume=False, expected_image_sha256=None,
              expected_snapshot_selection_sha256=None, review_only=False):
    """Normalize form choices without reading image contents or creating files."""
    if board_target not in CURRENT_ONLY_MODELS.values():
        _reader(board_target)
    if action not in ACTIONS:
        raise ValueError("Choose inspect, prepare, update or recovery-copy")
    expected_image_sha256 = current_sd_copy.validate_resume_pin(resume, expected_image_sha256)
    if resume and action not in ("prepare", "update", "recovery-copy"):
        raise ValueError("Resume is available for signed native prepare, update and recovery-copy")
    if resume and action == "update":
        snapshot_pin = expected_snapshot_selection_sha256
        if (not isinstance(snapshot_pin, str) or len(snapshot_pin) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in snapshot_pin)):
            raise ValueError("An independently recorded prior MBR and DATA selection SHA-256 is required to resume update")
    elif expected_snapshot_selection_sha256 is not None:
        raise ValueError("A prior snapshot selection SHA-256 is used only for update with --resume")
    if action != "update" and current_image:
        raise ValueError("A current image snapshot is used only for update")
    if action == "inspect" and output:
        raise ValueError("Inspect does not use an output folder")
    if release_version is not None and (
        not isinstance(release_version, str) or not release_version
        or release_version != release_version.strip() or len(release_version) > 128
    ):
        raise ValueError("An explicit expected release version is required for signed current media")
    if release_channel not in ("beta", "stable"):
        raise ValueError("Choose the expected beta or stable release channel")
    output_label = "Existing output folder" if resume else "New output folder"
    preview_without_output = review_only and output is None and not resume
    chosen = {"board_target": board_target, "action": action, "image": _path(image, "Candidate image"),
              "output": _path(output, output_label) if action != "inspect" and not preview_without_output else None,
              "current_image": _path(current_image, "Current image snapshot") if action == "update" else None}
    # Preserve the historical selection shape when no release identity is requested.
    if release_version is not None or release_channel != "beta":
        chosen.update(release_version=release_version, release_channel=release_channel)
    if resume:
        chosen.update(resume=True, expected_image_sha256=expected_image_sha256)
        if action == "update":
            chosen["expected_snapshot_selection_sha256"] = expected_snapshot_selection_sha256.lower()
    return chosen


def _inspect(chosen):
    # A recognized current schema is authenticated by the existing CLI reader.
    # Its failures propagate; none can downgrade to a historical integrity reader.
    image = Path(chosen["image"])
    target = chosen["board_target"]
    version, channel = chosen.get("release_version"), chosen.get("release_channel", "beta")
    if chosen["action"] == "update":
        current = current_sd_update_prepare.inspect_for_update(
            image, target, current_image=Path(chosen["current_image"]), version=version, channel=channel)
        if current is not None:
            return current
    if chosen["action"] in ("prepare", "recovery-copy"):
        current = current_sd_copy.inspect_for_copy(image, target, version=version, channel=channel)
    else:
        current = current_sd_install.inspect_current_sd_install(
            image, target, version=version, channel=channel, allow_published=chosen["action"] == "inspect",
            discover_version=version is None and chosen["action"] == "inspect")
    if current is not None:
        if chosen["action"] not in ("inspect", "prepare", "recovery-copy"):
            raise ValueError(
                "Signed current media can be inspected or copied here; update "
                "cannot rewrite its authenticated image. Use `dcent sdcard install "
                "--board-target " + chosen["board_target"] + " --payload <signed-sd-image> "
                "--release-version <expected-release-version> --release-channel "
                + chosen.get("release_channel", "beta") + " --dry-run` for the existing SD route.")
        return current
    if chosen.get("resume"):
        raise ValueError("Resume requires an authenticated current native SD release")
    if chosen["board_target"] in CURRENT_ONLY_MODELS.values():
        model = next(name for name, target in CURRENT_ONLY_MODELS.items() if target == chosen["board_target"])
        raise ValueError(model + " files require a signed current-media schema with an exact release version")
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


def plan_native_sd(*, review_only=False, **request):
    """Observe complete candidate/current identities; there is no physical writer."""
    chosen = selection(review_only=review_only, **request)
    if chosen["output"]:
        destination = Path(chosen["output"])
        if chosen.get("resume"):
            if not destination.is_dir():
                raise ValueError("Resume requires an existing signed-current output directory")
        elif destination.exists() or not destination.parent.is_dir():
            raise ValueError("Choose a new output folder under an existing parent")
        for source in (chosen["image"], chosen["current_image"]):
            if source:
                path = Path(source)
                directory = path if path.is_dir() else path.parent
                if destination == directory or directory in destination.parents:
                    raise ValueError("Output must be outside the original image folders")
    inspection = _inspect(chosen)
    if chosen.get("resume"):
        if chosen["action"] == "update":
            current_sd_update_prepare.validate_update_resume(
                inspection, expected_image_sha256=chosen["expected_image_sha256"],
                expected_snapshot_selection_sha256=chosen["expected_snapshot_selection_sha256"],
            )
        elif inspection.get("image_sha256") != chosen["expected_image_sha256"]:
            raise ValueError("Authenticated image SHA-256 differs from the supplied pin")
    return {"schema": SCHEMA, "selection": chosen, "inspection": inspection}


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
    if expected.get("update_profile") in (current_sd_update.PROFILE, current_sd_update.PRESERVED_PROFILE):
        resume_options = {}
        if chosen.get("resume"):
            resume_options = {
                "resume": True, "expected_image_sha256": chosen["expected_image_sha256"],
                "expected_snapshot_selection_sha256": chosen["expected_snapshot_selection_sha256"],
            }
        result = current_sd_update_prepare.prepare_current_sd_update(
            Path(chosen["image"]), chosen["board_target"], current_image=Path(chosen["current_image"]),
            output=Path(chosen["output"]), version=chosen.get("release_version"),
            channel=chosen.get("release_channel", "beta"), expected=expected, **resume_options)
        checkpoint("prepared")
        if _inspect(chosen) != expected:
            raise ValueError("Signed release or prior snapshot changed during update preparation")
        observed = current_sd_install.inspect_current_sd_install(
            Path(result["output_image"]), chosen["board_target"], version=expected["version"],
            channel=chosen.get("release_channel", "beta"))
        if observed != result["inspection"] or observed["image_sha256"] != result["output_image_sha256"]:
            raise ValueError("Prepared retained-data update changed after publication")
        checkpoint("output_verified")
        if _inspect(chosen) != expected:
            raise ValueError("Signed release or prior snapshot changed before update completion")
        return result
    if expected.get("copy_profile") == current_sd_copy.COPY_PROFILE:
        resume_options = (
            dict(resume=True, expected_image_sha256=chosen["expected_image_sha256"])
            if chosen.get("resume") else {}
        )
        result = current_sd_copy.copy_current_sd_media(
            Path(chosen["image"]), chosen["board_target"], output=Path(chosen["output"]),
            version=chosen.get("release_version"), channel=chosen.get("release_channel", "beta"),
            expected=expected, **resume_options)
        checkpoint("prepared")
        if _inspect(chosen) != expected:
            raise ValueError("Signed input files changed during copy")
        current_sd_copy.verify_copy(expected, result)
        checkpoint("output_verified")
        if _inspect(chosen) != expected:
            raise ValueError("Signed input files changed before completion")
        current_sd_copy.verify_copy(expected, result)
        return result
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


def signed_sd_install_command(image, target, version, channel):
    """Quote a local installer dry run for an exact signed image."""
    return shlex.join([
        "dcent", "sdcard", "install", "--board-target", target, "--payload", str(image),
        "--release-version", version, "--release-channel", channel, "--dry-run",
    ])


def describe_plan(plan):
    chosen, observed = plan["selection"], plan["inspection"]
    action = f"resume {chosen['action']}" if chosen.get("resume") else chosen["action"]
    lines = [f"Local native SD image: {chosen['board_target']}", f"Action: {action}",
             f"Candidate: {observed['image_path']}"]
    if observed.get("release_authentication_verified") and observed.get("image_sha256"):
        lines.append(f"Authenticated image SHA-256: {observed['image_sha256']}")
    if chosen["current_image"]:
        lines += [f"Current offline snapshot: {observed['current_image']['image_path']}",
                  ("The complete 64 MiB data partition stays byte-for-byte unchanged. The authenticated native image uses its bundled daemon."
                   if observed.get("update_profile") == current_sd_update.PRESERVED_PROFILE else
                   "Saved settings and identity remain. The stored daemon is archived beside the updated image. The image uses its bundled daemon."
                   if observed.get("managed_prior_override") is not None else
                   "The complete 64 MiB data partition will be preserved byte-for-byte.")]
        prior_selection = observed["current_image"].get("file", {}).get("selection_sha256")
        if prior_selection:
            lines.append(f"Prior MBR and DATA selection SHA-256: {prior_selection}")
    if chosen["output"]:
        output_label = "Existing host folder" if chosen.get("resume") else "New host folder"
        lines.append(f"{output_label}: {chosen['output']}")
    signed_copy = observed.get("copy_profile") == current_sd_copy.COPY_PROFILE
    signed_update = observed.get("update_profile") in (current_sd_update.PROFILE, current_sd_update.PRESERVED_PROFILE)
    if chosen.get("resume"):
        lines.append("Verify the existing file prefixes and complete the operation in that folder.")
    elif signed_copy:
        lines.append("Copy the verified image and required release files with the original image basename.")
    if observed.get("managed_prior_override") is not None and signed_update:
        lines.append("Keep the output folder and both SHA-256 values to resume daemon archival after an interruption.")
    if (signed_copy or signed_update) and chosen["output"]:
        prepared = Path(chosen["output"]) / current_sd_copy.source_image_name(observed)
        command = signed_sd_install_command(
            prepared, chosen["board_target"], observed["version"], observed["channel"],
        )
        image_kind = "copied" if signed_copy else "updated"
        lines.append(f"Validate the exact {image_kind} image with: {command}")
    if observed.get("startup_advisory"):
        lines.append(observed["message"])
    if chosen["action"] == "recovery-copy":
        lines.append("Recovery copy creates the selected fresh image with empty data; it does not restore earlier user data.")
    lines += ["Image and manifest identities are read automatically and checked again before completion.",
              "This action only prepares host files. No physical card is written and no miner is contacted.",
              "Release authentication verified; physical boot qualification remains separate."
              if observed.get("release_authentication_verified") is True else
              "Boot qualification and release authentication remain separate."]
    return "\n".join(lines)
