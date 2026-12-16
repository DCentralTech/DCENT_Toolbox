"""Check ordinary-file export permissions and the held BB recovery DTB correction."""

import json
import os
from pathlib import Path
import stat
import struct

import pytest

from dcent_toolbox.core import am3_bb_modern_boot as modern
from dcent_toolbox.core import am3_bb_nand_transaction as tx
from dcent_toolbox.core import am3_bb_recovery_bundle as bundle
from dcent_toolbox.core import am3_bb_stock_boot_inputs as stock
from dcent_toolbox.core.flattened_device_tree import parse_fdt
from dcent_toolbox.core.zynq_stock_boot_inputs import BootInputExportError
from tests.b3_bb_file_fixture import LAYOUTS, ROOT, components, loader, producer_args, sha
from tests.test_am3_bb_recovery_bundle import payloads as recovery_payloads
from tests.test_b3_bb_capsule_admission import emit, new_signer, read_product


ARTIFACTS = ROOT / "projects/dcentos/output/i02-recovery-artifacts-v4"
STOCK_ZIP = (
    ROOT / "research/firmware-archive/vnish-farm-2026-05-01/stock/x19/s19jpro"
    / "Antminer-S19j-Pro-Release-sd2nand-BBCtrl-20210622.zip"
)
OLD_DTB = "1376f849cd43b789b07f541030b1cc2435f135059de188b20a7439829604ba0d"


@pytest.mark.parametrize("mode", [pytest.param(0o720, id="group-write"),
                                  pytest.param(0o702, id="world-write")])
def test_stock_export_refuses_writable_parent(tmp_path, mode):
    if not STOCK_ZIP.is_file():
        pytest.skip(f"held Bitmain stock archive missing: {STOCK_ZIP.name}")
    parent = tmp_path / "export-parent"
    parent.mkdir(mode=0o700)
    parent.chmod(mode)
    assert parent.stat().st_uid == os.geteuid()
    assert stat.S_IMODE(parent.stat().st_mode) == mode
    with pytest.raises(BootInputExportError, match="^Owned output directory parent required$") as refused:
        stock.process_stock_boot_inputs("am3-bb-s19jpro", STOCK_ZIP, "export", parent / "roles")
    assert refused.value.output_created is False
    assert list(parent.iterdir()) == []


@pytest.fixture
def stale_dtb():
    path = ARTIFACTS / "devicetree.stale.dtb"
    if not path.is_file():
        pytest.skip(f"held stale DTB artifact missing: {path.name}")
    data = path.read_bytes()
    assert sha(data) == OLD_DTB
    return data


def test_signed_recovery_bundle_rejects_stale_nand_window(
    tmp_path, monkeypatch, recovery_payloads, stale_dtb,
):
    dt_name = bundle.RECOVERY_FILES[1]
    successor = recovery_payloads[dt_name]
    assert sha(successor) == modern.RECOVERY_DTB_SHA256
    for data, window_size in ((stale_dtb, 0), (successor, 4)):
        tree = parse_fdt(data)
        assert tree.ascii_string("/", "model") == modern.RECOVERY_MODEL
        assert list(tree.string_list("/", "compatible")) == modern.RECOVERY_COMPATIBLE
        assert tree.require_property("/ocp/gpmc@50000000/nand@0,0", "reg") == struct.pack(
            ">III", 0, 0, window_size
        )

    signer, _ = new_signer(tmp_path)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_HEX", raising=False)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_FILE", str(tmp_path / "authority.hex"))
    manifest = json.loads(bundle.manifest_bytes(recovery_payloads, sorted(bundle.KNOWN_BOOTLOADER_IMAGES)[0]))
    for label, data in (("successor", successor), ("stale", stale_dtb)):
        # The signature and declared member digest are valid for BOTH files.
        # Only the production recovery-profile binding should reject the stale one.
        manifest["files"][dt_name] = {"sha256": sha(data), "bytes": len(data)}
        signed = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode()
        archive = tmp_path / (label + ".tar.gz")
        archive.write_bytes(bundle.archive_bytes({
            **recovery_payloads, dt_name: data, "manifest.json": signed,
            "manifest.sig": signer.sign(signed),
        }))
        if label == "stale":
            with pytest.raises(ValueError, match="^reviewed BBCtrl recovery kernel/DTB digests required$"):
                bundle.load_bundle(archive)
        else:
            admitted = bundle.load_bundle(archive)
            assert admitted["signature_state"] == "verified_explicit_test_or_override_pin"
            assert admitted["native_install_authority"] is False


@pytest.mark.parametrize("layout", LAYOUTS)
def test_structured_reader_rejects_recovery_dtb_as_installed_carrier(tmp_path, stale_dtb, layout):
    signer, _ = new_signer(tmp_path)
    plan, members, _, _ = components(layout)
    members[tx.PAYLOADS["fdt"]] = stale_dtb
    args = producer_args(tmp_path / "inputs", layout, members)
    plan_path = tmp_path / "plan.json"
    plan_path.write_text(json.dumps(plan))
    args.extend(["--fixture-boot-plan", str(plan_path)])
    manifest = emit(ROOT, args + ["--plan"])["manifest"]
    signature = tmp_path / "detached.sig"
    signature.write_bytes(signer.sign(json.dumps(manifest, indent=2, sort_keys=True).encode()))
    capsule = tmp_path / "wrong-carrier.tar.gz"
    emit(ROOT, args + [
        "--fixture-signature", str(signature), "--fixture-authority", str(tmp_path / "authority.raw"),
        "--output", str(capsule),
    ])
    assert read_product(ROOT, capsule, tmp_path / "authority.hex", sha(loader(layout))) == [
        "capsule_ready", sha(capsule.read_bytes()), "payload DTB identity differs from the signed recipe",
    ]
