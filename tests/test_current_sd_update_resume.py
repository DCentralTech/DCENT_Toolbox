"""Resume interrupted signed retained-DATA updates using ordinary-file custody."""

import json
import os

import pytest

from dcent_toolbox.core import current_sd_update as media
from dcent_toolbox.core import current_sd_update_prepare as update
from tests.test_current_sd_update import TARGET, file_pin, tools
from tests.test_current_sd_update import authored as authored
from tests.test_current_sd_update import pristine as pristine
from tests.test_current_sd_update_preserved import SUPERVISOR


def observed(case):
    return update.inspect_for_update(case["image"], TARGET, current_image=case["snapshot"], version="0.10.0")


def pins_for(inspection):
    return {"expected_image_sha256": inspection["image_sha256"],
            "expected_snapshot_selection_sha256": inspection["current_image"]["file"]["selection_sha256"]}


def prepare(case, inspection, **options):
    return update.prepare_current_sd_update(case["image"], TARGET, current_image=case["snapshot"],
                                            output=case["output"], version="0.10.0", expected=inspection, **options)


def fail_during_file(monkeypatch, filename, written):
    original = update.custody._write

    def interrupted(directory, name, chunks):
        if name == filename:
            prefix = bytes(next(iter(chunks)))[:written]
            assert len(prefix) == written
            original(directory, name, (prefix,))
            raise OSError("interrupted test write")
        return original(directory, name, chunks)

    monkeypatch.setattr(update.custody, "_write", interrupted)


@tools
@pytest.mark.parametrize("retained_profile", ("v1", "v2"))
def test_recover_interrupted_image_and_receipt_byte_exactly(authored, monkeypatch, retained_profile):
    supervisor = SUPERVISOR.read_bytes() if retained_profile == "v2" else None
    with authored(supervisor=supervisor) as case:
        inspection = observed(case)
        profile = media.PRESERVED_PROFILE if supervisor else media.PROFILE
        assert inspection["update_profile"] == profile
        options = {"resume": True, **pins_for(inspection)}
        name = case["image"].name
        image = case["output"] / name
        binding = case["output"] / (name + ".update-in-progress.json")
        receipt = case["output"] / (name + ".update.json")
        with monkeypatch.context() as patch:
            fail_during_file(patch, name, 7391)
            with pytest.raises(update.custody.CopyError, match="interrupted test write") as failure:
                prepare(case, inspection)
        assert failure.value.outcome["partial_output_preserved"]
        before = file_pin(image)
        image_inode = image.stat().st_ino
        bound = json.loads(binding.read_bytes())
        assert bound["release_image_sha256"] == options["expected_image_sha256"]
        assert bound["snapshot_selection_sha256"] == options["expected_snapshot_selection_sha256"]
        if supervisor:
            import fcntl

            invalid = dict(options, expected_snapshot_selection_sha256="f" * 64)
            with pytest.raises(update.custody.CopyError, match="Prior snapshot selection SHA-256 differs"):
                prepare(case, inspection, **invalid)
            invalid_release = dict(options, expected_image_sha256="f" * 64)
            with pytest.raises(update.custody.CopyError, match="Authenticated image SHA-256 differs"):
                prepare(case, inspection, **invalid_release)
            binding.write_bytes(media.encoded(dict(bound, snapshot_selection_sha256="f" * 64)))
            with pytest.raises(update.custody.CopyError, match="differs from the authenticated prefix"):
                prepare(case, inspection, **options)
            binding.write_bytes(media.encoded(bound))
            unknown = case["output"] / "unexpected"
            unknown.write_bytes(b"preserve this existing file")
            with pytest.raises(update.custody.CopyError, match="Unexpected existing"):
                prepare(case, inspection, **options)
            assert unknown.read_bytes() == b"preserve this existing file"
            unknown.unlink()
            directory_fd = os.open(case["output"], os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(directory_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with pytest.raises(update.custody.CopyError, match="already in use"):
                    prepare(case, inspection, **options)
            finally:
                os.close(directory_fd)
        else:
            # Older implementations did not persist a transaction binding.
            binding.unlink()
            with monkeypatch.context() as patch:
                fail_during_file(patch, binding.name, 17)
                with pytest.raises(update.custody.CopyError, match="interrupted test write") as adoption:
                    prepare(case, inspection, **options)
            assert adoption.value.outcome["legacy_partial_adopted"]
            assert binding.stat().st_size == 17
            assert image.stat().st_ino == image_inode
        assert file_pin(image) == before and not receipt.exists()

        with monkeypatch.context() as patch:
            fail_during_file(patch, receipt.name, 31)
            with pytest.raises(update.custody.CopyError, match="interrupted test write") as failure:
                prepare(case, inspection, **options)
        assert failure.value.outcome["partial_output_preserved"]
        assert image.stat().st_ino == image_inode
        prefix = receipt.read_bytes()
        receipt_inode = receipt.stat().st_ino
        assert len(prefix) == 31 and binding.exists()

        if supervisor:
            receipt.write_bytes(b"?" + prefix[1:])
            with pytest.raises(update.custody.CopyError, match="differs from the authenticated prefix"):
                prepare(case, inspection, **options)
            assert receipt.read_bytes() == b"?" + prefix[1:]
            receipt.write_bytes(prefix)

        result = prepare(case, inspection, **options)
        assert result["publication"]["existing_output_reused"]
        assert result["publication"]["retained_prefix_bytes"][receipt.name] == len(prefix)
        assert result["output_image_sha256"] == bound["output_image_sha256"]
        assert result["data_preserved_byte_exact"] and not binding.exists()
        assert receipt.stat().st_ino == receipt_inode and image.stat().st_ino == image_inode
        completed = {item.name: (file_pin(item), item.stat().st_ino, item.stat().st_mtime_ns)
                     for item in case["output"].iterdir()}
        assert prepare(case, inspection, **options)["inspection"] == result["inspection"]
        assert completed == {item.name: (file_pin(item), item.stat().st_ino, item.stat().st_mtime_ns)
                             for item in case["output"].iterdir()}

        preserved = case["output"].with_name("resumed")
        case["output"].rename(preserved)
        uninterrupted = prepare(case, inspection)
        assert uninterrupted["output_image_sha256"] == result["output_image_sha256"]
        assert {item.name: file_pin(item) for item in case["output"].iterdir()} == {
            name: item[0] for name, item in completed.items()}
