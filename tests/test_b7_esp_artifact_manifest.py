"""Independently assemble an unsigned synthetic same-build package."""
import copy
import hashlib
from pathlib import Path
import sys

import pytest

SCRIPTS = Path(__file__).resolve().parents[2] / "dcentos-esp/scripts"


@pytest.fixture
def package(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    from verify_build_inputs import verify_build_inputs
    (tmp_path / "csv").write_bytes((SCRIPTS.parent / "partitions.csv").read_bytes())
    payloads = dict(elf=b"synthetic elf", sdkconfig=b"CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n",
                    bootloader=b"fixture loader", update=b"synthetic converted application",
                    csv=(tmp_path / "csv").read_bytes())
    payloads["partition-table"] = b"fixture partition bytes"
    payloads["ota-data-initial"] = b"fixture otadata"
    offsets = {"bootloader": 0, "partition-table": 0x8000, "ota-data-initial": 0xf000, "update": 0x20000}
    packed = bytearray(b"\xff" * (0x20000 + len(payloads["update"])))
    fmap = []
    for name, offset in offsets.items():
        data = payloads[name]
        packed[offset:offset+len(data)] = data
        fmap.append(dict(name=name, offset=offset, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    payloads["factory"] = bytes(packed)
    manifest = dict(build_id="fixture-1", target="bitaxe-gamma", revision="601", features=["bitaxe-gamma"],
                    layout="n8", profile="normal", ota={"appPartition":"ota_0","slotSize":0x300000},
                    factoryFlashMap=fmap, components={})
    for name, data in payloads.items():
        (tmp_path / name).write_bytes(data)
        manifest["components"][name] = dict(path=name, build_id="fixture-1", sha256=hashlib.sha256(data).hexdigest())
    return verify_build_inputs, manifest, copy.deepcopy(manifest)


def test_one_build_and_factory_slices(tmp_path, package):
    check, manifest, producer = package
    result = check(tmp_path, manifest, producer)
    assert result["headroom_bytes"] == [0x300000 - len(b"synthetic converted application")] * 2


@pytest.mark.parametrize("change", ["none", "substitute-update", "substitute-factory",
                                    "wrong-build", "misplaced-loader", "smaller-second-slot"])
def test_converter_outputs_before_signing(tmp_path, package, change):
    from shutil import copyfile
    from resolve_package_inputs import IDF_PRODUCTS
    from verify_build_inputs import verify_converted_images

    _, _, producer = package
    root = tmp_path / "idf"
    for name, suffix in IDF_PRODUCTS.items():
        target = root / suffix
        target.parent.mkdir(parents=True, exist_ok=True)
        copyfile(tmp_path / name, target)
    update, factory, csv = (tmp_path / k for k in ("update", "factory", "csv"))
    if change == "substitute-update":
        update.write_bytes(b"other update")
    elif change == "substitute-factory":
        factory.write_bytes(b"other factory")
    elif change == "wrong-build":
        producer["components"]["factory"]["build_id"] = "another"
    elif change == "misplaced-loader":
        body = bytearray(factory.read_bytes())
        body[:2] = b"xx"
        factory.write_bytes(body)
        producer["components"]["factory"]["sha256"] = hashlib.sha256(body).hexdigest()
    elif change == "smaller-second-slot":
        rows = csv.read_text().splitlines()
        row = next(row for row in rows if row.startswith("ota_1,"))
        cells = row.split(",")
        cells[4] = "0x1"
        csv.write_text("\n".join(",".join(cells) if line == row else line for line in rows))
    args = producer, root, csv, update, factory
    if change == "none":
        verify_converted_images(*args)
    else:
        with pytest.raises((ValueError, SystemExit)):
            verify_converted_images(*args)


@pytest.mark.parametrize("part", ["elf", "sdkconfig", "bootloader", "csv", "partition-table", "ota-data-initial",
                                 "update", "factory", "revision", "target", "features", "mixed", "slot", "flag-off"])
def test_mismatched_components(tmp_path, package, part):
    check, manifest, producer = package
    if part in manifest["components"]:
        (tmp_path / part).write_bytes(b"substitution")
    elif part == "mixed":
        manifest["components"]["bootloader"]["build_id"] = "other-build"
    elif part == "slot":
        manifest["ota"]["appPartition"] = "ota_1"
    elif part == "flag-off":
        data = b"# CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE is not set\n"
        (tmp_path / "sdkconfig").write_bytes(data)
        for record in (producer, manifest):
            record["components"]["sdkconfig"]["sha256"] = hashlib.sha256(data).hexdigest()
    else:
        manifest[part] = "wrong"
    with pytest.raises((ValueError, SystemExit)):
        check(tmp_path, manifest, producer)


@pytest.mark.parametrize("variant", ["ok", "split", "ambiguous", "other-elf", "other-layout",
                                     "flag-off", "experimental", "owner-override", "wrong-config-root", "stale-sys-id",
                                     "two-boards", "duplicate-board"])
def test_packagers_require_one_idf_build(tmp_path, package, variant):
    from shutil import copyfile
    from pathlib import Path
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "dcentos-esp/scripts/resolve_package_inputs.py"
    spec = importlib.util.spec_from_file_location("resolve_package_inputs", path)
    resolver = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(resolver)
    _, _, record = package
    build = tmp_path / "build"
    root = build / "esp-idf-sys-a/out/build"
    other = build / "esp-idf-sys-b/out/build"
    for name, suffix in resolver.IDF_PRODUCTS.items():
        member = (other if name == "bootloader" and variant == "split" else root) / suffix
        member.parent.mkdir(parents=True, exist_ok=True)
        copyfile(tmp_path / name, member)
        if variant == "ambiguous":
            (other / suffix).parent.mkdir(parents=True, exist_ok=True)
            copyfile(tmp_path / name, other / suffix)
    if variant in ("other-elf", "other-layout"):
        (tmp_path / ("elf" if variant == "other-elf" else "csv")).write_bytes(b"another build")
    elif variant == "flag-off":
        (tmp_path / "sdkconfig").write_text("CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=n\n")
        record["components"]["sdkconfig"]["sha256"] = hashlib.sha256((tmp_path / "sdkconfig").read_bytes()).hexdigest()
    elif variant == "experimental":
        record["features"].append("lab-owner")
    elif variant == "stale-sys-id":
        record["components"]["bootloader"]["build_id"] = "other"
    elif variant in ("two-boards", "duplicate-board"):
        record["features"].append("bitaxe-max" if variant == "two-boards" else record["target"])
    elif variant == "owner-override":
        record["features"].append("ds4432u-owner-override")
    config = (other if variant == "wrong-config-root" else root).parent / "sdkconfig"
    config.parent.mkdir(parents=True, exist_ok=True)
    copyfile(tmp_path / "sdkconfig", config)
    record["components"]["sdkconfig"]["path"] = str(config.relative_to(tmp_path))
    args = [tmp_path, tmp_path / "elf", tmp_path / "csv", record["target"], record]
    if variant == "ok":
        assert resolver.resolve(*args) == root
    else:
        with pytest.raises(ValueError):
            resolver.resolve(*args)


def test_schema2_update_and_bundle_are_distinct_public_vectors(tmp_path):
    """Retain only public verification data from the existing disposable fixture."""
    import json
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    import importlib.util
    helper = Path(__file__).with_name("test_esp_signed_flash_gate.py")
    spec = importlib.util.spec_from_file_location("b7_retained_bundle_fixture", helper)
    fixture = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixture)
    factory, update, manifest, public = fixture._write_signed_bundle(tmp_path)
    data = json.loads(manifest.read_bytes())
    update_sha = hashlib.sha256(update.read_bytes()).hexdigest()
    factory_sha = hashlib.sha256(factory.read_bytes()).hexdigest()
    fields = (f"schema=2\nboard_target={data['boardTarget']}\n"
              f"device_model={data['deviceModel']}\nversion={data['version']}\n")
    update_message = (fields + f"size={update.stat().st_size}\nsha256={update_sha}\n").encode()
    bundle_message = (fields + f"update_size={update.stat().st_size}\nupdate_sha256={update_sha}\n"
                      f"factory_size={factory.stat().st_size}\nfactory_sha256={factory_sha}\n").encode()
    key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
    for role, right, other in [("otaSignature", update_message, bundle_message),
                               ("signature", bundle_message, update_message)]:
        signature = bytes.fromhex(data[role])
        key.verify(signature, right)
        with pytest.raises(InvalidSignature):
            key.verify(signature, other)
    print("B7_PUBLIC_ROLES " + json.dumps({
        "public": public, "board_target": data["boardTarget"], "device_model": data["deviceModel"],
        "key_id": data["keyId"], "version": data["version"], "update_size": update.stat().st_size,
        "factory_size": factory.stat().st_size, "update_sha256": update_sha,
        "factory_sha256": factory_sha, "update_signature": data["otaSignature"],
        "bundle_signature": data["signature"],
        "body_recipe": "e901 followed by 65534 ASCII U bytes from test_esp_signed_flash_gate.py",
    }, sort_keys=True))
