"""Recover the exact checked managed override transformation after interruption."""

import json
import os

import pytest

from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as update
from dcent_toolbox.core import current_sd_update_retirement as retirement
from dcent_toolbox.core.sparse_output import write_sparse_chunks
from tests.test_current_sd_update import IDENTITY, OFFSET, file_pin, tools
from tests.test_current_sd_update import authored as authored
from tests.test_current_sd_update import pristine as pristine
from tests.test_current_sd_update_resume import fail_during_file, observed, pins_for, prepare


def stage_paths(case):
    image = case["output"] / case["image"].name
    return (image, image.with_name(image.name + ".update.json"),
            image.with_name(image.name + ".update-in-progress.json"), image.with_name(image.name + ".retirement-stage"))


def staged_roles(stage, binding):
    with update.custody._resources() as resources:
        directory = update.custody._Directory(stage.parent)
        resources.append(directory)
        _file, staged, _stat = retirement.read_stage(directory, stage.name, binding, resources)
        assert staged is not None
        return staged


def write_stage(stage, binding, data, backup, pristine_data, records):
    with stage.open("wb") as stream:
        write_sparse_chunks(stream, retirement.stage_chunks(binding, data, backup, pristine_data, records))


def fail_editor(*_args):
    pytest.fail("sealed retirement resumption reran the formatter")


@tools
def test_sealed_managed_retirement_resumes_then_verifies_without_the_editor(authored, monkeypatch):
    with authored(override=True) as case:
        inspection = observed(case)
        assert inspection["update_profile"] == media.PROFILE and inspection["managed_prior_override"]
        options = {"resume": True, **pins_for(inspection)}
        image, receipt, binding, stage = stage_paths(case)
        with monkeypatch.context() as patch:
            fail_during_file(patch, image.name, 7391)
            with pytest.raises(update.custody.CopyError, match="interrupted test write") as failure:
                prepare(case, inspection)
        assert failure.value.outcome["retirement_stage_created"]
        image_prefix = file_pin(image)
        image_inode = image.stat().st_ino
        sealed_pin = file_pin(stage)
        bound = binding.read_bytes()
        data, backup, pristine_data, records = staged_roles(stage, bound)
        assert media.decode_gzip(backup, len(case["old_daemon"])) == case["old_daemon"]

        monkeypatch.setattr(update, "_retire_override", fail_editor)
        lost = case["output"].with_name("temporarily-lost-stage")
        stage.rename(lost)
        with pytest.raises(update.custody.CopyError, match="requires its sealed retirement stage"):
            prepare(case, inspection, **options)
        assert file_pin(image) == image_prefix
        lost.rename(stage)

        wrong_data = data.replace(b"# TEST saved operator configuration", b"# TEST stale operator configuration", 1)
        assert wrong_data != data and len(wrong_data) == len(data)
        write_stage(stage, bound, wrong_data, backup, pristine_data, records)
        with pytest.raises(update.custody.CopyError, match="changed retained file bytes"):
            prepare(case, inspection, **options)
        assert file_pin(image) == image_prefix
        write_stage(stage, bound, data, backup, pristine_data, records)
        assert file_pin(stage) == sealed_pin

        with monkeypatch.context() as patch:
            fail_during_file(patch, receipt.name, 79)
            with pytest.raises(update.custody.CopyError, match="interrupted test write") as failure:
                prepare(case, inspection, **options)
        assert failure.value.outcome["retirement_stage_reused"] and file_pin(stage) == sealed_pin
        receipt_inode = receipt.stat().st_ino
        result = prepare(case, inspection, **options)
        assert result["publication"]["retirement_stage_reused"] and result["managed_prior_override_archived"]
        assert not stage.exists() and not binding.exists() and receipt.stat().st_ino == receipt_inode
        assert image.stat().st_ino == image_inode and image.read_bytes()[OFFSET:] == data
        assert result["tool_runs"] == json.loads(receipt.read_bytes())["tool_runs"] == records
        assert image.with_name(image.name + media.BACKUP_SUFFIX).read_bytes() == backup
        assert image.with_name(image.name + media.TEMPLATE_SUFFIX).read_bytes() == pristine_data
        complete = {p.name: (file_pin(p), p.stat().st_ino, p.stat().st_mtime_ns) for p in image.parent.iterdir()}
        repeated = prepare(case, inspection, **options)
        assert repeated["publication"]["completed_retirement_output_verified"]
        assert repeated["tool_runs"] == records and repeated["inspection"] == result["inspection"]
        assert complete == {p.name: (file_pin(p), p.stat().st_ino, p.stat().st_mtime_ns) for p in image.parent.iterdir()}


@tools
def test_unsealed_work_restarts_but_complete_stage_survives_a_lost_decision(authored, monkeypatch):
    with authored(override=True) as case:
        inspection = observed(case)
        options = {"resume": True, **pins_for(inspection)}
        image, _receipt, binding, stage = stage_paths(case)
        with monkeypatch.context() as patch:
            fail_during_file(patch, stage.name, 29)
            with pytest.raises(update.custody.CopyError, match="interrupted test write"):
                prepare(case, inspection)
        assert stage.stat().st_size == 29 and not image.exists() and binding.exists()
        initial_binding = binding.stat().st_ino
        original_write = update.custody._write

        def stop_after_sealing(directory, name, chunks):
            original_write(directory, name, chunks)
            if name == stage.name:
                raise OSError("interrupted after retirement stage write returned")

        with monkeypatch.context() as patch:
            patch.setattr(update.custody, "_write", stop_after_sealing)
            with pytest.raises(update.custody.CopyError, match="interrupted after retirement stage"):
                prepare(case, inspection, **options)
        assert not image.exists() and binding.stat().st_ino == initial_binding
        assert staged_roles(stage, binding.read_bytes())[0]
        # A complete stage also carries its own binding. Recreate a lost marker
        # using the already authenticated scope, without another editor run.
        os.unlink(binding)
        monkeypatch.setattr(update, "_retire_override", fail_editor)
        result = prepare(case, inspection, **options)
        assert result["publication"]["retirement_stage_reused"]
        assert result["managed_prior_override_archived"] and image.is_file()
        assert not stage.exists() and not binding.exists()
