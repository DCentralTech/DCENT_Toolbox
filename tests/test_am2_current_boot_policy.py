"""Current/retained AM2 uEnv admission on complete signed host-file cards.

The optional held-card cases use real FAT, SquashFS, ext4 and Ed25519 readers.
No frozen source image is changed and no removable device is accessed.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import signed_zynq_sd_card as signed
from dcent_toolbox.core import zynq_native_sd_card as reader

ROOT = Path(__file__).resolve().parents[3]
TARGETS = ("am2-s17p", "am2-s19pro")


def test_current_boot_pin_scope_and_frozen_legacy_identity_remain_exact():
    assert reader.AM2_BOOT["uEnv.txt"] == (
        4375, "c88bd40cdb0bab27f68f927aa9a2a2e51c2c749321f1d98b15ed94ebd053f335"
    )
    for target in reader.AM2_BOOT_TARGETS:
        expected = reader.AM2_S17_UENV_PIN if target in reader.AM2_S17_RECOVERY_TARGETS else reader.AM2_CURRENT_UENV_PIN
        assert reader.current_am2_boot_pins(target) == {**reader.AM2_BOOT, "uEnv.txt": expected}
    for unknown in ("am2-s17", "am2-s19j", "am3-s19pro", "am2-s17p\n"):
        with pytest.raises(ValueError, match="exact independently known"):
            reader.current_am2_boot_pins(unknown)


def test_legacy_uenv_admission_is_explicit_and_evidence_bound():
    """SD-ADV-M3: legacy admission is a named policy, never a silent default.

    read_am2_boot must refuse to guess: omitting allow_legacy is a TypeError,
    and the legacy uEnv pin stays bound to the published-media evidence
    record (the two drop-1 images measured to carry the 4375-B text).
    """
    # Omitting the policy cannot silently mean "legacy allowed" (the old
    # default) or "current only" — it must not resolve at all.
    with pytest.raises(TypeError):
        reader.read_am2_boot(bytes(96 * reader.MIB), "am2-s19pro")
    with pytest.raises(ValueError, match="explicit Boolean legacy boot policy"):
        reader.read_am2_boot(bytes(96 * reader.MIB), "am2-s19pro", allow_legacy="yes")
    evidence = reader.AM2_LEGACY_UENV_EVIDENCE
    assert (evidence["uEnv.txt"]["bytes"], evidence["uEnv.txt"]["sha256"]) == reader.AM2_BOOT["uEnv.txt"]
    assert {row["target"] for row in evidence["published_images"]} == {"am2-s17p", "am2-s19pro"}
    # The current pins are NOT the published bytes; the record that admits
    # the legacy text must never quietly migrate onto the current pins.
    for pin in (reader.AM2_CURRENT_UENV_PIN, reader.AM2_S17_UENV_PIN):
        assert pin != reader.AM2_BOOT["uEnv.txt"]


@pytest.fixture(scope="module")
def held_cards():
    directory = ROOT / "projects/dcentos/output/beta-enablement-20260907/native30-zynq-sd-private-v1"
    if not all((directory / target / "dcentos-sd.img").is_file() for target in TARGETS):
        pytest.skip("complete retained native30 AM2 cards unavailable")
    if not shutil.which("mkfs.fat") or not shutil.which("mcopy"):
        pytest.skip("real native FAT formatter/copy tools unavailable")
    scripts = ROOT / "projects/dcentos/scripts"
    if not scripts.is_dir():
        pytest.skip("firmware producer source unavailable in standalone toolbox export")
    sys.path.insert(0, str(scripts))
    from native_zynq_sd import current_release as producer

    result = {}
    for target in TARGETS:
        path = directory / target / "dcentos-sd.img"
        raw = path.read_bytes()
        manifest = json.loads(Path(str(path) + ".manifest.json").read_bytes())
        assert hashlib.sha256(raw).hexdigest() == manifest["image_sha256"]
        # SD-ADV-M3: the held/published cards ship the legacy uEnv; that
        # admission is the explicit named policy.
        boot = reader.read_am2_boot(raw[reader.MIB:97 * reader.MIB], target, allow_legacy=True)
        assert reader._pin(boot["uEnv.txt"]) == reader._expected(reader.AM2_BOOT["uEnv.txt"])
        result[target] = (raw, manifest, boot)
    yield producer, result
    sys.path.remove(str(scripts))


def _fat_image(directory: Path, boot: dict[str, bytes]) -> bytes:
    fat = directory / "boot.vfat"
    with fat.open("xb") as stream:
        stream.truncate(96 * reader.MIB)
    subprocess.run(
        ["mkfs.fat", "--invariant", "-F", "32", "-s", "1", "-n", "DCENTOS", str(fat)],
        check=True, capture_output=True,
    )
    sources = directory / "boot-inputs"
    sources.mkdir()
    for name, payload in sorted(boot.items()):
        path = sources / name
        path.write_bytes(payload)
        subprocess.run(
            ["mcopy", "-i", str(fat), str(path), "::" + name],
            check=True, capture_output=True,
        )
    return fat.read_bytes()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("variant", ["legacy", "current", "crossed", "altered"])
def test_complete_signed_am2_card_selects_exact_target_uenv(
    held_cards, tmp_path, monkeypatch, target, variant
):
    producer, held = held_cards
    original, original_manifest, legacy_boot = held[target]
    raw, manifest = original, copy.deepcopy(original_manifest)
    if variant != "legacy":
        destination = target if variant != "crossed" else next(t for t in TARGETS if t != target)
        boot = producer.am2_boot_assets(destination, legacy_boot)
        if variant == "altered":
            boot["uEnv.txt"] = boot["uEnv.txt"][:-1] + b"!"
        fat = _fat_image(tmp_path, boot)
        raw = original[:reader.MIB] + fat + original[97 * reader.MIB:]
        manifest["artifacts"]["uEnv.txt"] = reader._pin(boot["uEnv.txt"])
        manifest["artifacts"]["boot.vfat"] = reader._pin(fat)
        manifest["partitions"][0] = reader._pin(fat)
        manifest["image_sha256"] = hashlib.sha256(raw).hexdigest()

    path = tmp_path / "dcentos-sd.img"
    path.write_bytes(raw)
    Path(str(path) + ".manifest.json").write_text(json.dumps(manifest))
    authority = Ed25519PrivateKey.generate()
    public = authority.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", public.hex())
    Path(str(path) + ".sig").write_bytes(authority.sign(raw))
    if variant in ("crossed", "altered"):
        with pytest.raises(ValueError, match="held boot identity differs: uEnv.txt"):
            signed.inspect_signed_zynq_card(path, target)
    else:
        result = signed.inspect_signed_zynq_card(path, target)
        assert result["release_authentication_verified"] is True
        assert result["independent_boot_and_root_verified"] is True
        assert result["board_target"] == target
        assert result["image_sha256"] == manifest["image_sha256"]
    # Frozen artifact bytes and its original manifest remain the fixture,
    # rather than being silently rewritten to the new accepted pin.
    assert hashlib.sha256(original).hexdigest() == original_manifest["image_sha256"]
