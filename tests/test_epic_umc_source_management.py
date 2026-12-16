# SPDX-License-Identifier: GPL-3.0-only
"""Ordinary-file custody tests for ePIC source management SD bundles."""

from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import epic_umc_source_management as source


def test_receipt_pin_and_rail_are_checked_before_companion_files(tmp_path: Path):
    receipt = {
        "schema": "dcentos.epic-umc-source-management-sd/v1",
        "state": "source_built_management_sd_prepared",
        "board_family": "epic-umc-stm32mp153",
        "management_root": {"rail": "legacy-s19"},
    }
    body = json.dumps(receipt).encode()
    (tmp_path / "SOURCE-SD.json").write_bytes(body)
    with pytest.raises(ValueError, match="independent pin"):
        source.verify_source_management(tmp_path, "antminer", "0" * 64)
    with pytest.raises(ValueError, match="selected exact rail"):
        source.verify_source_management(tmp_path, "antminer", sha256(body).hexdigest())


def test_receipt_symlink_is_refused(tmp_path: Path):
    content = tmp_path / "other"
    content.write_bytes(b"{}")
    (tmp_path / "SOURCE-SD.json").symlink_to(content)
    with pytest.raises(ValueError, match="[Ss]ymlink|[Rr]egular|[Oo]rdinary"):
        source.verify_source_management(tmp_path, "antminer", sha256(b"{}").hexdigest())


def test_autoboot_receipt_requires_the_pinned_source_and_exact_rail(tmp_path: Path):
    receipt = {
        "schema": "dcentos.epic-umc-source-autoboot-sd/v1",
        "state": "source_built_removable_sd_autoboot_prepared",
        "board_family": "epic-umc-stm32mp153",
        "management_root": {"rail": "legacy-s19", "witness_signature_verified": True},
        "secondary_root_slot_empty": True,
        "source_uboot_commit": "0" * 40,
        "source_archive": source._SOURCE_ARCHIVE,
        "source_stage_inputs": {"tf-a.stm32": source._FSBL},
        "control_aliases": source._ALIASES,
        "permits_hardware_publication": False,
    }
    body = json.dumps(receipt).encode()
    (tmp_path / "AUTOBOOT-SD.json").write_bytes(body)
    pin = sha256(body).hexdigest()
    with pytest.raises(ValueError, match="independent pin"):
        source.verify_source_autoboot(tmp_path, "legacy-s19", "0" * 64)
    with pytest.raises(ValueError, match="selected exact rail"):
        source.verify_source_autoboot(tmp_path, "antminer", pin)
    with pytest.raises(ValueError, match="reviewed development profile"):
        source.verify_source_autoboot(tmp_path, "legacy-s19", pin)


def test_published_single_miner_binding_refuses_crossed_model_and_rail():
    result = source.recovery.source_autoboot_model("antminer", " Antminer S21 XP ", "a3hb70502")
    assert result["model"] == "Antminer S21 XP"
    assert result["observed_hashboard_id"] == "A3HB70502"
    with pytest.raises(ValueError, match="published Antminer S21 Pro hashboard roster"):
        source.recovery.source_autoboot_model("antminer", "S21 Pro", "A3HB70502")
    with pytest.raises(ValueError, match="Standard rail"):
        source.recovery.source_autoboot_model("dual-antminer", "S21 XP", "A3HB70502")


def test_prepared_autoboot_resumes_same_inode_and_refuses_corrupt_prefix(tmp_path: Path):
    payload = b"ePIC media" * 25
    original = tmp_path / "source"
    original.mkdir()
    (original / source._AUTO_IMAGE).write_bytes(payload)
    (original / source._AUTO_RECEIPT).write_bytes(b"{source receipt}")
    result = {"rail": "antminer", "image_sha256": sha256(payload).hexdigest(), "image_path": str(original)}
    model = source.recovery.source_autoboot_model("antminer", "S21 XP", "A3HB70502")
    owned = tmp_path / "owned"
    owned.mkdir(mode=0o700)

    with source.ordinary._resources() as resources:
        anchored = source.ordinary._Directory(original)
        resources.append(anchored)
        image = source.ordinary._File(anchored, source._AUTO_IMAGE, len(payload))
        resources.append(image)
        receipt = source.ordinary._File(anchored, source._AUTO_RECEIPT, 1024)
        resources.append(receipt)
        for label, prefix in (("corrupted", b"x" * 7), ("healthy", payload[:7])):
            output = owned / label
            output.mkdir(mode=0o700)
            request = output / source._PREPARATION
            request.write_bytes(source._preparation_receipt(receipt, result, model))
            request.chmod(0o600)
            destination = output / source._AUTO_IMAGE
            destination.write_bytes(prefix)
            destination.chmod(0o600)
            inode = destination.stat().st_ino
            if label == "corrupted":
                with pytest.raises(ValueError, match="differs from the authenticated prefix"):
                    source._copy_verified_autoboot(output, receipt, [image], result, resources,
                                                  resume=True, binding=model)
                assert destination.read_bytes() == prefix
                assert not (output / source._AUTO_RECEIPT).exists()
            else:
                completed = source._copy_verified_autoboot(output, receipt, [image], result, resources,
                                                           resume=True, binding=model)
                assert completed["retained_prefix_bytes"][source._AUTO_IMAGE] == len(prefix)
                assert destination.read_bytes() == payload
                assert (output / source._AUTO_RECEIPT).read_bytes() == b"{source receipt}"
            assert destination.stat().st_ino == inode


def test_partition_companion_and_unused_bytes_are_checked():
    payload = b"root"
    companion = SimpleNamespace(name="root.ext2", size=len(payload), sha=sha256(payload).hexdigest())
    partition = {"name": "rootfs", "first_lba": 1, "size_bytes": 8}
    card = bytes(512) + payload + bytes(4)

    def image(body):
        return SimpleNamespace(chunks=lambda start, stop: iter((body[start:stop],)))

    source._partition_matches(image(card), partition, companion)
    with pytest.raises(ValueError, match="embedded partition"):
        source._partition_matches(image(card.replace(payload, b"swap")), partition, companion)
    with pytest.raises(ValueError, match="Unexpected data"):
        source._partition_matches(image(card[:-1] + b"x"), partition, companion)
    with pytest.raises(ValueError, match="Unexpected data"):
        source._partition_matches(image(card), partition)
