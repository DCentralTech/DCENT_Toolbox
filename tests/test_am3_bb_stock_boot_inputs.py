# SPDX-License-Identifier: GPL-3.0-only
"""Exercise BBCtrl stock recovery input custody with exact held releases."""

from hashlib import sha256
import os
from pathlib import Path
import stat
import zipfile

import pytest

from dcent_toolbox.core import am3_bb_stock_boot_inputs as inputs
from dcent_toolbox.core import am3_bb_merged_stock_boot_inputs as merged
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.flash_readiness import stock_boot_input_preview


STOCK = (Path(__file__).resolve().parents[3]
         / "research/firmware-archive/vnish-farm-2026-05-01/stock/x19")
S19J = "am3-bb-s19j"
S19JPRO = "am3-bb-s19jpro"
S19JPLUS = "am3-bb-s19j-plus"
ARCHIVES = {
    S19J: STOCK / "s19j/Antminer-S19j-Release-sd2nand-BBCtrl-20210622.zip",
    S19JPRO: STOCK / "s19jpro/Antminer-S19j-Pro-Release-sd2nand-BBCtrl-20210622.zip",
    S19JPLUS: STOCK / "s19j-plus/Antminer-S19j+-Release-sd2nand-BBCtrl-2022-12262043.zip",
}
pytestmark = pytest.mark.skipif(
    not ordinary._backend_available(), reason="requires Linux ordinary file support",
)


def held_archive(target: str) -> Path:
    path = ARCHIVES[target]
    if not path.is_file():
        pytest.skip(f"held BBCtrl stock release missing for {target}")
    return path


def assert_private_export_parent(output, record_property):
    parent = output.parent
    info = parent.lstat()
    record_property("export_parent", str(parent))
    record_property("export_parent_mode", oct(stat.S_IMODE(info.st_mode)))
    record_property("export_parent_uid", info.st_uid)
    record_property("exporter_euid", os.geteuid())
    assert stat.S_ISDIR(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o700
    assert info.st_uid == os.geteuid()


@pytest.mark.parametrize("target,release", ((S19J, "20210622"), (S19JPRO, "20210622"), (S19JPLUS, "20221226")))
def test_exact_stock_files_replay_and_resume(target: str, release: str, tmp_path: Path, record_property) -> None:
    source = held_archive(target)
    output = tmp_path / "roles"
    assert_private_export_parent(output, record_property)
    original = inputs.process_stock_boot_inputs(target, source, "inspect")
    copied = inputs.process_stock_boot_inputs(target, source, "export", output)
    receipt = copied["receipt"]
    assert original["receipt"] == receipt
    assert receipt["source_archive_pin_verified"] and copied["original_stock_archive_reauthenticated"]
    assert receipt["stock_release"] == release
    assert receipt["schema"] == f"dcentos.bbctrl-{release}-stock-recovery-inputs/v1"
    assert receipt.get("stock_hardware_variant") == ("BBCtrl_BHB42701" if target == S19JPLUS else None)
    assert receipt["stock_recovery_can_write_nand_on_boot"] and not receipt["boot_or_install_authority"]
    assert receipt["stock_sd_paths"]["bin/update.bmu"] == "update.bmu"
    assert len(receipt["files"]) == 10

    with zipfile.ZipFile(source) as archive:
        for source_name, output_name in receipt["stock_sd_paths"].items():
            body = (output / output_name).read_bytes()
            assert body == archive.read(source_name)
            assert receipt["files"][output_name] == {"sha256": sha256(body).hexdigest(), "bytes": len(body)}

    if target == S19J:
        topology = receipt["stock_hashboard_topology"]
        assert topology["stock_hashboard_selectors"] == ["BHB42701"]
        assert topology["source_bmu_sha256"] == receipt["files"]["update.bmu"]["sha256"]
        assert set(topology["stock_geometry"]) == {"BHB42701"}
        geometry = topology["stock_geometry"]["BHB42701"]
        assert (geometry["asic"], geometry["chips_per_chain"], geometry["declared_slots"]) == ("BM1362", 108, 4)
        signatures = topology["stock_signature_verification"]
        assert signatures["bmu_model"] == "S19j" and signatures["bmu_master_signature_verified"]
        assert len(signatures["outer_detached_signatures_verified"]) == 4
        assert not topology["physical_controller_binding_verified"]
        assert stock_boot_input_preview(target)["stock_hashboard_selectors"] == ["BHB42701"]
        document = output / "S19J-BBCTRL-20210622-BOOT-INPUTS.json"
        altered = {**receipt, "stock_hashboard_topology": {**topology, "stock_hashboard_selectors": ["BHB42702"]}}
        document.write_bytes(ordinary._encoded(altered))
        with pytest.raises(ValueError, match=document.name):
            inputs.process_stock_boot_inputs(target, source, "verify", output)
        historical = ordinary._encoded({key: value for key, value in receipt.items() if key != "stock_hashboard_topology"})
        document.write_bytes(historical)
    else:
        assert "stock_hashboard_topology" not in receipt

    update = output / "update.bmu"
    inode = update.stat().st_ino
    with update.open("r+b") as partial:
        partial.truncate(8_175)
    resumed = inputs.process_stock_boot_inputs(target, source, "resume", output)
    assert resumed["retained_prefix_bytes"]["update.bmu"] == 8_175
    assert update.stat().st_ino == inode
    checked = inputs.process_stock_boot_inputs(target, source, "verify", output)
    assert checked["output_readback_matches"] and checked["receipt"] == receipt
    if target == S19J:
        assert document.read_bytes() == historical


@pytest.mark.parametrize("target,sibling", ((S19J, S19JPRO), (S19JPRO, S19J), (S19JPLUS, S19JPRO), (S19JPRO, S19JPLUS)))
def test_genuine_sibling_stock_zip_cannot_create_output(target: str, sibling: str, tmp_path: Path) -> None:
    output = tmp_path / "absent"
    with pytest.raises(ValueError, match="Exact qualified .* stock recovery ZIP package bytes"):
        inputs.process_stock_boot_inputs(target, held_archive(sibling), "export", output)
    assert not output.exists()


def test_s19j_pro_plus_does_not_inherit_s19j_plus_stock_target(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="Choose an exact supported BBCtrl stock recovery target"):
        inputs.process_stock_boot_inputs("am3-bb-s19jpro-plus", held_archive(S19JPLUS), "export", tmp_path / "absent")


@pytest.mark.parametrize("target,source_directory,source_name,variant,offset", (
    ("am3-bb-s19jpro-a", "s19jpro-a", merged.S19J_PRO_A_SOURCE, "BBCtrl_BHB42601_A", 66994402),
    ("am3-bb-s19pro", "s19pro", merged.S19_PRO_SOURCE, "BBCtrl_BHB42XXX", 61360093),
    ("am3-bb-s19-classic", "s19-126", merged.S19_CLASSIC_SOURCE, "BBCtrl_BHB42XXX", 43395790),
    ("am3-bb-s19-88", "s19-88", merged.S19_CLASSIC_SOURCE, "BBCtrl_BHB42801", 54195426),
    ("am3-bb-s19jpro-pic", "s19jpro", merged.S19J_PRO_NOPIC_SOURCE, "BBCtrl_BHB42601", 66994402),
    ("am3-bb-s19j-88-nopic", "s19-126", merged.S19_CLASSIC_SOURCE, "BBCtrl_BHB42XXX", 43395790),
    ("am3-bb-s19j-126-nopic", "s19-126", merged.S19_CLASSIC_SOURCE, "BBCtrl_BHB42XXX", 43395790),
))
def test_exact_bbctrl_merge_exports_only_authenticated_boot_inputs(
    target, source_directory, source_name, variant, offset, tmp_path: Path, record_property,
) -> None:
    source = STOCK / source_directory / source_name
    if not source.is_file():
        pytest.skip(f"held Bitmain {target} merge missing")
    output = tmp_path / "roles"
    assert_private_export_parent(output, record_property)
    copied = merged.process_stock_boot_inputs(target, source, "export", output)
    receipt = copied["receipt"]
    assert receipt["selected_inner_bmu"]["variant"] == variant
    assert receipt["selected_inner_bmu"]["offset"] == offset
    assert receipt["selected_inner_bmu_and_component_signatures_verified"]
    assert not receipt["whole_container_and_component_signatures_verified"]
    assert not receipt["boot_or_install_authority"]
    if target == merged.S19_88.target:
        topology = receipt["stock_hashboard_topology"]
        assert topology["stock_hashboard_selectors"] == ["BHB42801"]
        assert set(topology["stock_geometry"]) == {"BHB42801"}
        assert topology["stock_geometry"]["BHB42801"]["chips_per_chain"] == 88
        assert topology["stock_geometry"]["BHB42801"]["stock_psu_versions"] == [115, 120]
        assert not topology["physical_controller_binding_verified"]
        assert "nopic_variant_evidence" not in receipt
    if target == merged.S19J_PRO_PIC.target:
        topology = receipt["stock_hashboard_topology"]
        selectors = ["BHB42601", "BHB42621", "BHB42641"]
        assert topology["stock_hashboard_selectors"] == selectors
        assert set(topology["stock_geometry"]) == set(selectors)
        assert all(row["chips_per_chain"] == 126 and row["pic_type"] == "PIC1704"
                   for row in topology["stock_geometry"].values())
        assert not topology["physical_controller_binding_verified"]
        assert "nopic_variant_evidence" not in receipt
    assert set(receipt["files"]) == {
        "BOOT.bin", "BOOT.bin.sig", "devicetree.dtb", "devicetree.dtb.sig", "uImage", "uImage.sig",
        "miner.pem", "miner.pem.sig",
    }
    kernel = output / "uImage"
    inode = kernel.stat().st_ino
    with kernel.open("r+b") as interrupted:
        interrupted.truncate(4099)
    resumed = merged.process_stock_boot_inputs(target, source, "resume", output)
    assert resumed["retained_prefix_bytes"]["uImage"] == 4099
    assert kernel.stat().st_ino == inode
    assert merged.process_stock_boot_inputs(target, source, "verify", output)["receipt"] == receipt


@pytest.mark.parametrize("release", (
    "s19jpro/Antminer-S19j-Pro-merge-release-20221226125147.bmu",
    "s19jpro-plus/Antminer-S19j-Pro+-merge-release-20230628120953.bmu",
    f"s19pro/{merged.S19_PRO_SOURCE}",
))
def test_pro_a_merge_never_uses_the_siblings_stock_source(release: str, tmp_path: Path) -> None:
    source = STOCK / release
    if not source.is_file():
        pytest.skip("held Bitmain sibling merge missing")
    output = tmp_path / "absent"
    with pytest.raises(ValueError, match="Exact qualified S19j Pro-A BBCtrl|bounded regular file"):
        merged.process_stock_boot_inputs("am3-bb-s19jpro-a", source, "export", output)
    assert not output.exists()


def test_s19_pro_merge_requires_its_parent_even_with_the_same_bbctrl_selector(tmp_path: Path) -> None:
    source = STOCK / "s19jpro/Antminer-S19j-Pro-merge-release-20221226125147.bmu"
    if not source.is_file():
        pytest.skip("held Bitmain S19j Pro merge missing")
    output = tmp_path / "absent"
    with pytest.raises(ValueError, match="Exact qualified S19 Pro BBCtrl|bounded regular file"):
        merged.process_stock_boot_inputs("am3-bb-s19pro", source, "export", output)
    assert not output.exists()
