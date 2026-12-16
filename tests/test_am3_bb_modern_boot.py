import gzip
import importlib.util
from pathlib import Path
import struct
import uuid

import pytest

from dcent_toolbox.core import am3_bb_modern_boot as profile
from dcent_toolbox.core import am3_bb_nand_transaction as tx
fixture_spec = importlib.util.spec_from_file_location("_i02_transaction_fixture", Path(__file__).with_name("test_am3_bb_nand_transaction.py"))
fixtures = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixtures)
build_capsule, FileNand, signing_key, uimage = fixtures.build_capsule, fixtures.FileNand, fixtures.signing_key, fixtures.uimage

ARTIFACT = Path(__file__).resolve().parents[2]/"dcentos/output/i02-recovery-artifacts-v4/uImage"


def built_kernel():
    if not ARTIFACT.is_file():
        pytest.skip("actual v4 source-built recovery kernel required")
    return ARTIFACT.read_bytes()


def plan_changes():
    return {"schema": profile.SCHEMA, "load_profile": profile.LOAD_PROFILE,
            "recovery_profile": profile.RECOVERY_PROFILE, "console": "ttyS0",
            "sd_recovery_files": {"dcent-recovery/uImage": profile.RECOVERY_KERNEL_SHA256,
                                  "dcent-recovery/devicetree.dtb": profile.RECOVERY_DTB_SHA256,
                                  "dcent-recovery/uramdisk.image.gz": "b"*64}}


def test_actual_lzma_kernel_decodes_to_independent_build_image_receipt():
    result = profile.kernel_envelope(built_kernel())
    assert result == {"uncompressed_image_bytes": 15375660, "compression_offset": 0x5034,
                      "compression": "lzma",
                      "uncompressed_image_sha256": "b5e9fbedd86c1984dbcfb34da26fbee20171d74f8a2376c7b5f1cffc93bc9741"}


def synthetic_zimage(image, *, truncate=False):
    blob = gzip.compress(image, mtime=0)
    if truncate:
        blob = blob[:-4]
    output = bytearray(128)+blob
    struct.pack_into("<III", output, 36, 0x016f2818, 0, len(output))
    return uimage(bytes(output), 2)


def test_declared_header_does_not_hide_overflow_or_truncated_compression():
    with pytest.raises(ValueError, match="exceeds 32 MiB"):
        profile.kernel_envelope(synthetic_zimage(bytes(profile.IMAGE_LIMIT+1)))
    with pytest.raises(ValueError, match="complete bounded"):
        profile.kernel_envelope(synthetic_zimage(bytes(4096), truncate=True))
    broken = bytearray(built_kernel()); broken[-16] ^= 1
    with pytest.raises(ValueError, match="wrapper/header"):
        profile.kernel_envelope(bytes(broken))


def test_modern_capsule_generates_distinct_safe_load_addresses(tmp_path, signing_key):
    capsule = build_capsule(tmp_path/"modern.tar.gz", signing_key, plan_changes=plan_changes(),
                            payload_changes={"payload/uImage": built_kernel()})
    loaded = tx.load_boot_capsule(capsule)
    assert "fatload mmc 0:1 0x84000000 dcent-recovery/devicetree.dtb" in loaded["bootcmd"]
    assert "nand read 0x85000000 0x2820000" in loaded["bootcmd"]
    assert "bootm 0x80200000 0x85000000 0x84000000" in loaded["bootcmd"]
    assert "0x80f80000" not in loaded["bootcmd"]
    assert profile.recovery_identity(loaded["plan"])[0] != loaded["plan"]["model"]


@pytest.mark.parametrize("changed", [{"load_profile": "legacy"}, {"recovery_profile": "generic-beaglebone"},
                                    {"console": "ttyO0"}, {"sd_recovery_files": {name: "c"*64 for name in tx.RECOVERY_FILES}}])
def test_signed_modern_recipe_still_refuses_profile_substitution(tmp_path, signing_key, changed):
    plan = dict(plan_changes(), **changed)
    capsule = build_capsule(tmp_path/"bad.tar.gz", signing_key, plan_changes=plan,
                            payload_changes={"payload/uImage": built_kernel()})
    with pytest.raises(ValueError):
        tx.load_boot_capsule(capsule)


def test_distinct_recovery_identity_prepares_then_restores_original_source(tmp_path, signing_key):
    capsule = build_capsule(tmp_path/"modern.tar.gz", signing_key, plan_changes=plan_changes(),
                            payload_changes={"payload/uImage": built_kernel()})
    adapter = FileNand(tmp_path/"nand")
    adapter.unit.update(model=profile.RECOVERY_MODEL, compatible=profile.RECOVERY_COMPATIBLE)
    directory = tmp_path/"transaction"
    prepared = tx.prepare_transaction(capsule, directory, adapter)
    nonce = str(uuid.uuid4())
    token = tx.confirmation_token(prepared["prepared_sha256"], adapter.identity(), "install", nonce)
    adapter.fault = "write-5"
    result = tx.execute_transaction(directory, adapter, token=token, nonce=nonce)
    assert result["state"] == "original_source_restored_boot_pending"
    assert {part: tx._file_sha(adapter.directory/f"mtd{part}") for part in range(12)} == adapter.initial
    assert set(adapter.writes) == {5, 11}


def test_recovery_dtb_pin_matches_nonzero_nand_io_source_successor():
    # A digest identity check, not evidence of physical boot or NAND operation.
    assert profile.RECOVERY_DTB_SHA256 == "24bf6567e6b1f1f9a6055f763f992100a8765fce78d256d5b798ccd00702b92c"
    profile.validate_recovery_pins(plan_changes())


@pytest.mark.parametrize("dtb_sha256", [
    "1376f849cd43b789b07f541030b1cc2435f135059de188b20a7439829604ba0d",
    "0"*64,
])
def test_recovery_dtb_pin_rejects_stale_or_substituted_digest(dtb_sha256):
    plan = plan_changes()
    plan["sd_recovery_files"]["dcent-recovery/devicetree.dtb"] = dtb_sha256
    with pytest.raises(ValueError, match="kernel/DTB differ"):
        profile.validate_recovery_pins(plan)


def test_recovery_dtb_pin_keeps_recovery_kernel_binding():
    plan = plan_changes()
    plan["sd_recovery_files"]["dcent-recovery/uImage"] = "0"*64
    with pytest.raises(ValueError, match="kernel/DTB differ"):
        profile.validate_recovery_pins(plan)
