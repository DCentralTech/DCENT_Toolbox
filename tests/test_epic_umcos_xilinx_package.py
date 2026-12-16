# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact ePIC Xilinx package tests using retained assets when present."""

from pathlib import Path

import pytest

from dcent_toolbox.core.epic_powerplay_swu_package import PowerplaySwuError
from dcent_toolbox.core.epic_umcos_xilinx_package import PROFILES, analyze_epic_umcos_xilinx_package


@pytest.mark.parametrize("profile,kernel_size,rootfs_size", [
    (PROFILES[0], 3_988_824, 31_807_907),
    (PROFILES[1], 3_978_168, 31_972_797),
    (PROFILES[2], 3_978_176, 32_085_669),
    (PROFILES[3], 3_978_168, 32_742_715),
])
def test_xilinx_stock_update_has_two_distinct_fit_roles(profile, kernel_size, rootfs_size):
    root = Path(__file__).resolve().parents[3]
    if profile.release == "1.28.4":
        references = root.parent / "firmware-references/epic-20261108"
    else:
        references = root / "research/firmware-archive/epic-umcos" / f"v{profile.release}"
    source = references / profile.zip_name
    if not source.is_file():
        pytest.skip("retained ePIC stock Xilinx update ZIP is absent")
    analysis = analyze_epic_umcos_xilinx_package(source)
    assert analysis.release == profile.release
    kernel, rootfs = analysis.images
    assert (kernel.manifest_device, kernel.manifest_offset) == ("/dev/mtd0", 0x02000000)
    assert (rootfs.manifest_device, rootfs.manifest_offset) == ("/dev/mtd1", 0)
    assert (kernel.embedded_image.image_type, kernel.embedded_image.data_size) == ("kernel", kernel_size)
    assert (rootfs.embedded_image.image_type, rootfs.embedded_image.data_size) == ("ramdisk", rootfs_size)
    assert kernel.embedded_image.load_address_hex == "0x00008000"
    assert kernel.embedded_image.hashes == rootfs.embedded_image.hashes == ()


def test_renamed_candidate_with_wrong_bytes_is_refused(tmp_path):
    profile = PROFILES[-1]
    source = tmp_path / profile.zip_name
    with source.open("wb") as handle:
        handle.truncate(profile.zip_size_bytes)
    with pytest.raises(PowerplaySwuError, match="source-sha256"):
        analyze_epic_umcos_xilinx_package(source)
