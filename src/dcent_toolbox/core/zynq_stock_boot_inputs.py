# SPDX-License-Identifier: GPL-3.0-only
"""Read or export exact independently rooted Zynq stock boot inputs."""
from __future__ import annotations

from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
import os
from pathlib import Path
import tempfile

from dcent_toolbox.bmu import BmuSingleHeader, parse_bmu, verify_bmu
from dcent_toolbox.bmu.zynq_boot_inspect import inspect_zynq_bmu_boot

from . import current_sd_copy as ordinary, hydro_stock_topology, t21_stock_topology
from .am2_xilinx_held_media_census import HELD_XILINX_MEDIA
from .native_sd_image import direct_path, direct_path_stat, read_regular_snapshot
from .uboot_legacy_image import parse_uboot_legacy_image

ROLES = ("BOOT.bin", "devicetree.dtb", "uImage")
MAX_BMU_BYTES = 32 * 1024**2


@dataclass(frozen=True)
class StockMergeMember:
    size_bytes: int
    sha256: str
    board_label: str
    inner_offset: int

    @property
    def pin(self):
        return {"bytes": self.size_bytes, "sha256": self.sha256}


@dataclass(frozen=True)
class StockVariantWitness:
    original_psu_from_publisher: str
    minerfs_sha256: str
    topology_sha256: str
    hashboard_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class StockBootProfile:
    target: str
    subtype: str
    source_bytes: int
    source_sha256: str
    release: str
    label: str
    identifier: str
    receipt: str
    schema: str
    selector: str | None = None
    header_firmware_version: str | None = None
    merge: StockMergeMember | None = None
    legacy_header_miner_type: bytes | None = None
    hydro_variant: StockVariantWitness | None = None
    nopic_variant: StockVariantWitness | None = None

    @property
    def source_pin(self):
        return {"bytes": self.source_bytes, "sha256": self.source_sha256}

    @property
    def success_state(self):
        return f"{self.identifier}_stock_boot_inputs_verified"


S21_HYDRO = StockBootProfile(
    target="am2-s21-hydro", subtype="zynq7007_HHB68XXX", source_bytes=18158335,
    source_sha256="b711fb6eee5b863c56bc8e7728778b4f979e9a2f7644cdfbf1d6c970a0da5934",
    release="20260224", label="S21 Hydro FR-1.20", identifier="s21_hydro_fr120",
    receipt="S21-HYDRO-FR120-BOOT-INPUTS.json", schema="dcentos.s21-hydro-fr120-offline-authenticated-stock-inputs/v1",
)
S21_HYDRO_20240519 = StockBootProfile(
    target=S21_HYDRO.target, subtype=S21_HYDRO.subtype, source_bytes=18154832,
    source_sha256="66ee4e64a55c80ff026ec80b97c8ea4ae085f61845cecb9278b072dd276a1e69",
    release="20240519", label="S21 Hydro May 2024", identifier="s21_hydro_20240519",
    receipt="S21-HYDRO-20240519-BOOT-INPUTS.json",
    schema="dcentos.s21-hydro-hhb68xxx-20240519-offline-authenticated-stock-inputs/v1",
)
S19_XP_HYDRO = StockBootProfile(
    target="am2-s19xp-hydro", subtype="zynq7007_HHB56XXX", source_bytes=30881274,
    source_sha256="1c1ceb5f74cf12b851e7e3c5d00b799bb3c8ec0686a03b0baf7fb422cdea4a3b",
    release="20240923", label="S19 XP Hydro HHB56XXX 20240923", identifier="s19_xp_hydro_hhb56xxx_20240923",
    receipt="S19-XP-HYDRO-20240923-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-hydro-hhb56xxx-offline-authenticated-merged-stock-inputs/v1",
    selector="HHB56XXX",
    merge=StockMergeMember(
        size_bytes=18143664, sha256="e357c257d00c590764c6ff1319a48d80e6f3e9398b9fe60c97dfdd3125c3c4bc",
        board_label="Antminer S19 XP Hyd.", inner_offset=12737610,
    ),
)
S19_XP_HYDRO_20230908 = StockBootProfile(
    target="am2-s19xp-hydro", subtype="zynq7007_HHB56XXX", source_bytes=30622225,
    source_sha256="c7bfc733c3d2208446ad1068048ea72705337b6049dda4c4422b004c25dfd1fe",
    release="20230908041025", label="S19 XP Hydro HHB56XXX September 2023",
    identifier="s19_xp_hydro_hhb56xxx_20230908",
    receipt="S19-XP-HYDRO-20230908-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-hydro-hhb56xxx-202309-offline-authenticated-merged-stock-inputs/v1",
    selector="HHB56XXX", header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=18013735, sha256="66f75093c0cd9c0db6769bf920a35a227c160da71c38d436e3daadc8fa4dbff4",
        board_label="Antminer S19 XP Hyd.", inner_offset=16384,
    ),
)
S19_XP_PLUS_HYDRO = StockBootProfile(
    target="am2-s19xp-plus-hydro", subtype="zynq7007_HHB68XXX", source_bytes=18170306,
    source_sha256="97d2c285e096040afbc7259fb924a0473cb66c6db0d3cd50e5a8e3ff1a6d5058",
    release="20251009", label="S19 XP+ Hydro FR-1.27", identifier="s19_xp_plus_hydro_fr127",
    receipt="S19-XP-PLUS-HYDRO-FR127-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-plus-hydro-fr127-offline-authenticated-stock-inputs/v1",
)
S19E_XP_HYDRO = StockBootProfile(
    target="am2-s19exp-hydro", subtype="zynq7007_HHB56XXX", source_bytes=18142100,
    source_sha256="bd930de795375aa442b9d26abc28ccbf5452ef8c8251fc55a03562ba9cd83c59",
    release="20240624", label="S19e XP Hydro June 2024", identifier="s19e_xp_hydro_20240624",
    receipt="S19E-XP-HYDRO-20240624-BOOT-INPUTS.json",
    schema="dcentos.s19e-xp-hydro-hhb56xxx-offline-authenticated-stock-inputs/v1",
    selector="H6HB56702",
)
T19_PRO_HYDRO = StockBootProfile(
    target="am2-t19pro-hydro", subtype="zynq7007_HHB56XXX", source_bytes=18149429,
    source_sha256="55caa74212370b55c86f5b68e415a0e111e74dc32866cd042d96f07d553b5dca",
    release="20240417", label="T19 Pro Hydro April 2024", identifier="t19_pro_hydro_20240417",
    receipt="T19-PRO-HYDRO-20240417-BOOT-INPUTS.json",
    schema="dcentos.t19-pro-hydro-hhb56xxx-offline-authenticated-stock-inputs/v1",
)
T19_HYDRO = StockBootProfile(
    target="am2-t19-hydro", subtype="", source_bytes=17989365,
    source_sha256="a75032033d39d064bbe0ec5d6ba3c2d7379de15f39cb3305c6778926664aa44f",
    release="202212121629", label="T19 Hydro HHB28602 December 2022", identifier="t19_hydro_20221212",
    receipt="T19-HYDRO-20221212-BOOT-INPUTS.json",
    schema="dcentos.t19-hydro-hhb28602-offline-authenticated-stock-inputs/v1",
    selector="HHB28602", header_firmware_version="", legacy_header_miner_type=b"S19\0\0\0\0\0",
)
S19_HYDRO = StockBootProfile(
    target="am2-s19-hydro", subtype="", source_bytes=17989023,
    source_sha256="a96ca601e7b9e360cb884401072579d23b74579b5f7578d0dd24b6c02cb04dc8",
    release="202212170935", label="S19 Hydro HHB28601 December 2022", identifier="s19_hydro_20221217",
    receipt="S19-HYDRO-20221217-BOOT-INPUTS.json",
    schema="dcentos.s19-hydro-hhb28601-offline-authenticated-stock-inputs/v1",
    selector="HHB28601", header_firmware_version="", legacy_header_miner_type=b"S19\0\0\0\0\0",
)
S19I = StockBootProfile(
    target="am2-s19i", subtype="", source_bytes=17901577,
    source_sha256="b47bf39c24dfac770361289d129912d61d6e7374b926e14cdeac5c0975c61c25",
    release="202104272304", label="S19i NBS2003 April 2021", identifier="s19i_20210427",
    receipt="S19I-20210427-BOOT-INPUTS.json",
    schema="dcentos.s19i-nbs2003-offline-authenticated-stock-inputs/v1",
    selector="NBS2003", header_firmware_version="", legacy_header_miner_type=b"S19\0\0\0\0\0",
)
S19A = StockBootProfile(
    target="am2-s19a", subtype="", source_bytes=17994126,
    source_sha256="c3cef704b38a8c3743e4b70ecff96494b948aa647ecf41f8cf50a7be6b17ad96",
    release="202212061830", label="S19a BHB28611 December 2022", identifier="s19a_20221206",
    receipt="S19A-20221206-BOOT-INPUTS.json",
    schema="dcentos.s19a-bhb28611-offline-authenticated-stock-inputs/v1",
    selector="BHB28611", header_firmware_version="", legacy_header_miner_type=b"\x02\0\0\0\0\0\0\0",
)
S19A_SOURCE = "Antminer-S19a-release-202212061830.bmu"
S19A_PRO = StockBootProfile(
    target="am2-s19apro", subtype="", source_bytes=17994250,
    source_sha256="72eef8eaaacbb1ef327a336ae0a8965d6773d2feee118a54dadb12083d7b983f",
    release="202212061831", label="S19a Pro BHB28501 December 2022", identifier="s19a_pro_20221206",
    receipt="S19A-PRO-20221206-BOOT-INPUTS.json",
    schema="dcentos.s19a-pro-bhb28501-offline-authenticated-stock-inputs/v1",
    selector="BHB28501", header_firmware_version="", legacy_header_miner_type=b"\x03\0\0\0\0\0\0\0",
)
S19A_PRO_SOURCE = "Antminer-S19a-Pro-release-202212061831.bmu"
S19_88 = StockBootProfile(
    target="am2-s19-88", subtype="zynq7007_BHB42801", source_bytes=155379647,
    source_sha256="b1af3d886e5862f9d7c5f054cc04a225c9f02975d9ae63ab1aa298d3051a7b0a",
    release="20221227070716", label="S19 (88) BHB42801 December 2022", identifier="s19_88_bhb42801_20221227",
    receipt="S19-88-BHB42801-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19-88-bhb42801-20221227-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42801", header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=18011779, sha256="47169431c2d69abed70001cf5863906da2a1310fd31c52725f4186d510b87842",
        board_label="Antminer S19", inner_offset=77794037,
    ),
)
_BHB428_ZYNQ_MINERFS = "97f5e093b0bc701e94f826efbd7050d988de073afffc99ce81a1c9400264c9b2"
_BHB42_2022_TOPOLOGY = "61a6404ba73cbd81a178656f3677ecd111283984c8ce88d46e83614396d0ffe8"
S19_88_NOPIC = replace(
    S19_88, target="am2-s19j-88-nopic", selector=None,
    label="S19j 88 NoPIC December 2022", identifier="s19j_88_nopic_20221227",
    receipt="S19J-88-NOPIC-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19j-88-nopic-20221227-offline-authenticated-stock-inputs/v1",
    nopic_variant=StockVariantWitness(
        "APW121417b", _BHB428_ZYNQ_MINERFS, _BHB42_2022_TOPOLOGY, ("BHB42811", "BHB42821", "BHB42831"),
    ),
)
S19_126_NOPIC = replace(
    S19_88, target="am2-s19j-126-nopic", selector="BHB42841",
    label="S19j 126 NoPIC December 2022", identifier="s19j_126_nopic_20221227",
    receipt="S19J-126-NOPIC-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19j-126-nopic-20221227-offline-authenticated-stock-inputs/v1",
    nopic_variant=StockVariantWitness(
        "APW121215d/e/f/g", _BHB428_ZYNQ_MINERFS, _BHB42_2022_TOPOLOGY, ("BHB42841",),
    ),
)
S19J_PRO_NOPIC = StockBootProfile(
    target="am2-s19jpro-nopic", subtype="zynq7007_BHB42XXX", source_bytes=137416061,
    source_sha256="47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5",
    release="20221226125147", label="S19j Pro NoPIC December 2022", identifier="s19j_pro_nopic_20221226",
    receipt="S19J-PRO-NOPIC-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-nopic-20221226-offline-authenticated-stock-inputs/v1", header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=18011759, sha256="e6c5ecda57617717f051b7847bd310dfd6f09d9393d5f9ecc80ed075b3ead82b",
        board_label="Antminer S19j Pro", inner_offset=12585055,
    ),
    nopic_variant=StockVariantWitness(
        "APW121215d/e/f/g", "2e6742cb8260bea280794985b6dae8690f8154d283a24d3c2f4a1d86a1bb4d24",
        _BHB42_2022_TOPOLOGY, ("BHB42603", "BHB42631", "BHB42651"),
    ),
)
S19J_PRO_PIC = replace(
    S19J_PRO_NOPIC, target="am2-xil-s19jpro-pic", subtype="zynq7007_BHB42601", selector="BHB42601",
    label="S19j Pro PIC Xilinx December 2022", identifier="s19j_pro_pic_zynq_20221226",
    receipt="S19J-PRO-PIC-ZYNQ-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-pic-zynq-20221226-offline-authenticated-merged-stock-inputs/v1",
    merge=StockMergeMember(
        size_bytes=18011632, sha256="fdfada6c6142e8e75b6d5f347aabeb138836faae544294e229dbcafc5acdf972",
        board_label="Antminer S19j Pro", inner_offset=77794058,
    ),
    nopic_variant=None,
)
S19J_PRO_PIC_SOURCE = "Antminer-S19j-Pro-merge-release-20221226125147.bmu"
S19J_PRO_PLUS = StockBootProfile(
    target="am2-xil-s19jpro-plus", subtype="zynq7007_BHB42XXX", source_bytes=43413715,
    source_sha256="269e131528c342f93dd44989ec9b2fe4ad3b4cf2af3935067179b867c9d8b5f8",
    release="20230628120953", label="S19j Pro+ Xilinx June 2023", identifier="s19j_pro_plus_zynq_20230628",
    receipt="S19J-PRO-PLUS-ZYNQ-20230628-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-plus-zynq-20230628-offline-authenticated-stock-inputs/v1",
    selector="BHB42612", header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=18011976, sha256="062db27ac846e6f991a6513654ff45cd6cccde36fcc5b08d06a60e098cd02d0f",
        board_label="Antminer S19j Pro+", inner_offset=25401739,
    ),
)
S19J_PRO_PLUS_SOURCE = "Antminer-S19j-Pro+-merge-release-20230628120953.bmu"
S19J_PRO_PLUS_NOPIC = replace(
    S19J_PRO_PLUS, target="am2-s19jpro-plus-nopic",
    label="S19j Pro Plus NoPIC June 2023", identifier="s19j_pro_plus_nopic_20230628",
    receipt="S19J-PRO-PLUS-NOPIC-20230628-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-plus-nopic-20230628-offline-authenticated-stock-inputs/v1",
    nopic_variant=StockVariantWitness(
        "APW121215d/e/f/g", "36169d3f53d1a008b3c783be586b8f3bf229408755854375b18a1beca4af72dd",
        "2d9c21074d252e92a2b344c91948403b23c6c48f84aef1a7ed8c96736d524a85", ("BHB42612",),
    ),
)
S19K_PRO_BHB56902 = StockBootProfile(
    target="am2-s19kpro-bhb56902", subtype="zynq7007_BHB56XXX", source_bytes=44604212,
    source_sha256="46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c",
    release="20251010", label="S19k Pro BHB56902 FR-1.28", identifier="s19k_pro_bhb56902_fr128",
    receipt="S19K-PRO-BHB56902-FR128-BOOT-INPUTS.json",
    schema="dcentos.s19k-pro-bhb56902-fr128-offline-authenticated-stock-inputs/v1",
    selector="BHB56902",
    merge=StockMergeMember(
        size_bytes=18130984, sha256="be1e31ad33fba6223a7c4d63dca7f146ca1dd6b79214bb124fe11118768e7024",
        board_label="Antminer S19k Pro", inner_offset=13753344,
    ),
    nopic_variant=StockVariantWitness(
        "APW121215d/e/f/g", "2e94e42fb04255b26614841b700beb702f710e1715637e8cfb7074b227cb6b3a",
        "5d94e70b7f436b9f17e556118b25a5f8893fc01018be9420772081160ddd0529", ("BHB56902",),
    ),
)
S19_NOPIC_STOCK_INPUTS = (S19_88_NOPIC, S19_126_NOPIC, S19J_PRO_NOPIC, S19J_PRO_PLUS_NOPIC, S19K_PRO_BHB56902)
S19J = StockBootProfile(
    target="am2-xil-s19j", subtype="zynq7007_BHB42XXX", source_bytes=57639174,
    source_sha256="6d970a299da56e988960c56861e373384fb1d65cf3be41811a990906b77a8ef9",
    release="20221226012642", label="S19j Xilinx December 2022", identifier="s19j_zynq_20221226",
    receipt="S19J-ZYNQ-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-zynq-20221226-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX", header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=18011759, sha256="e6c5ecda57617717f051b7847bd310dfd6f09d9393d5f9ecc80ed075b3ead82b",
        board_label="Antminer S19j", inner_offset=16384,
    ),
)
S19J_SOURCE = "Antminer-S19j-merge-release-20221226012642.bmu"
S19_XP = StockBootProfile(
    target="am2-xil-s19xp", subtype="zynq7007_BHB56XXX", source_bytes=48129170,
    source_sha256="caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2",
    release="20250207", label="S19 XP Xilinx February 2025", identifier="s19_xp_zynq_20250207",
    receipt="S19-XP-ZYNQ-20250207-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-zynq-20250207-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB56XXX",
    merge=StockMergeMember(
        size_bytes=20312841, sha256="2456ef46d3b61be4cf47f436ad2650743e51b7eb238d145b7f9ce2d4557e8752",
        board_label="Antminer S19 XP", inner_offset=27816329,
    ),
)
S19_XP_SOURCE = "Antminer-S19-XP-merge-release-20250208020137.bmu"
S19J_XP = StockBootProfile(
    target="am2-xil-s19j-xp", subtype="zynq7007_BHB56XXX", source_bytes=45943529,
    source_sha256="5e27809fabb9a687d1da4c53132d0dd017f63e8b29e822c834f3b24b851a5427",
    release="20250213", label="S19j XP Xilinx February 2025", identifier="s19j_xp_zynq_20250213",
    receipt="S19J-XP-ZYNQ-20250213-BOOT-INPUTS.json",
    schema="dcentos.s19j-xp-zynq-20250213-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB56XXX",
    merge=StockMergeMember(
        size_bytes=18128976, sha256="8daedc44762f4004f59c9ed756316b0f019ed27abb06c060cce727beb31a5aae",
        board_label="Antminer S19j XP", inner_offset=27814553,
    ),
)
S19J_XP_20241013 = StockBootProfile(
    target=S19J_XP.target, subtype=S19J_XP.subtype, source_bytes=45900340,
    source_sha256="0d6e7fc2958528750d3e8b6078bcb4bad17e661e0ecd752c5ebae273190b6851",
    release="20241013", label="S19j XP Xilinx October 2024", identifier="s19j_xp_zynq_20241013",
    receipt="S19J-XP-ZYNQ-20241013-BOOT-INPUTS.json",
    schema="dcentos.s19j-xp-zynq-20241013-offline-authenticated-merged-stock-inputs/v1",
    selector=S19J_XP.selector,
    merge=StockMergeMember(
        size_bytes=18107663, sha256="5bfbbd37fdc5de21d12d05f129c4e79b9dc57cd6501ef59f8094628636b6026c",
        board_label="Antminer S19j XP", inner_offset=27792677,
    ),
)
S19J_XP_SOURCE_FILENAMES = (
    "Antminer-S19j-XP-merge-release-20250214022253.bmu",
    "Antminer-S19j-XP-merge-release-20241014031336.bmu",
)
S19_PRO_HYDRO = StockBootProfile(
    target="am2-s19pro-hydro", subtype="zynq7007_HHB426X2", source_bytes=18128351,
    source_sha256="2d156e9ed226d716cbcc5a78d582f712ce8082e69bc05d3e0c33b2ac748d1977",
    release="202402021734", label="S19 Pro Hydro HHB426X2 20240202", identifier="s19_pro_hydro_20240202",
    receipt="S19-PRO-HYDRO-20240202-BOOT-INPUTS.json",
    schema="dcentos.s19-pro-hydro-hhb426x2-offline-authenticated-stock-inputs/v1",
    header_firmware_version="",
)
S19_PRO_HYDRO_20230308 = StockBootProfile(
    target=S19_PRO_HYDRO.target, subtype=S19_PRO_HYDRO.subtype, source_bytes=18013324,
    source_sha256="ad6f824da21b17524048910bd04e3095f0f8c7b7d9860e9bf9ef977c88c91568",
    release="202303081529", label="S19 Pro Hydro HHB426X2 20230308", identifier="s19_pro_hydro_20230308",
    receipt="S19-PRO-HYDRO-20230308-BOOT-INPUTS.json",
    schema="dcentos.s19-pro-hydro-hhb426x2-20230308-offline-authenticated-stock-inputs/v1",
    header_firmware_version="",
)
S19_PRO_PLUS_HYDRO = StockBootProfile(
    target="am2-s19pro-plus-hydro", subtype="zynq7007_HHB42XXX", source_bytes=18012367,
    source_sha256="99a15af6b0f73b1a8bd8126b1dc85fc82e4ad4e9f915bdc21ed23d9c79086bd5",
    release="202303081530", label="S19 Pro+ Hydro HHB42XXX 20230308", identifier="s19_pro_plus_hydro_20230308",
    receipt="S19-PRO-PLUS-HYDRO-20230308-BOOT-INPUTS.json",
    schema="dcentos.s19-pro-plus-hydro-hhb42xxx-offline-authenticated-stock-inputs/v1",
    header_firmware_version="",
)
S21_XP_HYDRO = StockBootProfile(
    target="am2-s21xp-hydro", subtype="zynq7007_HHB70XXX", source_bytes=18141633,
    source_sha256="4b925e200ce5867d6c3b88789f22827cccb0c7900925761bf03f40716a3980d1",
    release="20260108", label="S21 XP Hydro FR-1.70", identifier="s21_xp_hydro",
    receipt="S21-XP-HYDRO-BOOT-INPUTS.json", schema="dcentos.s21-xp-hydro-offline-authenticated-stock-inputs/v1",
)
S21_XP_HYDRO_20241011 = StockBootProfile(
    target="am2-s21xp-hydro", subtype="zynq7007_HHB70XXX", source_bytes=18154696,
    source_sha256="383d57370af32ad207f4fe2d1bb01876ac75fad3bf013907f21455bc1cab645a",
    release="20241011", label="S21 XP Hydro October 2024", identifier="s21_xp_hydro_20241011",
    receipt="S21-XP-HYDRO-20241011-BOOT-INPUTS.json",
    schema="dcentos.s21-xp-hydro-20241011-offline-authenticated-stock-inputs/v1",
)
S21_PLUS_HYDRO = StockBootProfile(
    target="am2-s21plus-hydro", subtype="zynq7007_H6HB70701", source_bytes=31503459,
    source_sha256="b7ece471d71f225965db94721a95a4e3c09ef1eed50c637e30639e7e3bf08719",
    release="20251024", label="S21+ Hydro FR-1.23", identifier="s21_plus_hydro_fr123",
    receipt="S21-PLUS-HYDRO-FR123-BOOT-INPUTS.json",
    schema="dcentos.s21-plus-hydro-fr123-offline-authenticated-merged-stock-inputs/v1",
    selector="H6HB70701",
    merge=StockMergeMember(
        size_bytes=18163811, sha256="16b9e67520945d5ca2009b9810539cd1b2a5f302364a31c20974b97f5e4db0bd",
        board_label="Antminer S21+ Hyd.", inner_offset=16384,
    ),
)
S21_PLUS_HYDRO_20250219 = StockBootProfile(
    target="am2-s21plus-hydro", subtype="zynq7007_H6HB70701", source_bytes=30915580,
    source_sha256="9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e",
    release="20250219", label="S21+ Hydro February 2025", identifier="s21_plus_hydro_20250219",
    receipt="S21-PLUS-HYDRO-20250219-BOOT-INPUTS.json",
    schema="dcentos.s21-plus-hydro-20250219-offline-authenticated-merged-stock-inputs/v1",
    selector="H6HB70701",
    merge=StockMergeMember(
        size_bytes=18162580, sha256="e02a8d9e6e7bf2bd4db60165c84c1b2f469b11f19abc3dddc658c6b944217902",
        board_label="Antminer S21+ Hyd.", inner_offset=12753000,
    ),
)
S21_PLUS_HYDRO_FR1135 = StockBootProfile(
    target=S21_PLUS_HYDRO.target, subtype=S21_PLUS_HYDRO.subtype, source_bytes=31863533,
    source_sha256="ad8a695385bdd29a81975b5f8cefcc5a196546b9f825b7e5c5d5b92e937de53a",
    release="20261111", label="S21+ Hydro FR-1.135", identifier="s21_plus_hydro_fr1135",
    receipt="S21-PLUS-HYDRO-FR1135-BOOT-INPUTS.json",
    schema="dcentos.s21-plus-hydro-fr1135-offline-authenticated-merged-stock-inputs/v1",
    selector=S21_PLUS_HYDRO.selector,
    merge=StockMergeMember(
        size_bytes=18329325, sha256="e604ab785fa68964a35011ea73cfbeb8e25daf83d7008899ac936ed1e0b20b8d",
        board_label="Antminer S21+ Hyd.", inner_offset=16384,
    ),
)
S21_XP_HYDRO_HV = replace(
    S21_XP_HYDRO, target="am2-s21xp-hydro-hv", selector="H6HB70502",
    label="S21 XP Hydro HV FR-1.70", identifier="s21_xp_hydro_hv_fr170",
    receipt="S21-XP-HYDRO-HV-FR170-BOOT-INPUTS.json",
    schema="dcentos.s21-xp-hydro-hv-fr170-offline-authenticated-stock-inputs/v1",
    hydro_variant=StockVariantWitness(
        "APW11G0", "6974007b3f8ae843b7bf94be3b01883598d7d90afff0a941862f18c98ccc224e",
        "af1f52b339574609de87060f05683a160583bd31b7b84b2ee3b599c67b8099fb",
    ),
)
S21_PLUS_HYDRO_HV = replace(
    S21_PLUS_HYDRO_FR1135, target="am2-s21plus-hydro-hv", selector="H6HB70704",
    label="S21+ Hydro HV FR-1.135", identifier="s21_plus_hydro_hv_fr1135",
    receipt="S21-PLUS-HYDRO-HV-FR1135-BOOT-INPUTS.json",
    schema="dcentos.s21-plus-hydro-hv-fr1135-offline-authenticated-merged-stock-inputs/v1",
    hydro_variant=StockVariantWitness(
        "APW11G0", "4b20eff7e619fdfb6423756830431cc6ad9657845fe195efb13139df7b4e3efc",
        "30efb6194a86350194616bb65e651fb423faa3aacf1b36e06eb389483df4c7d1",
    ),
)
S21_PLUS_HYDRO_HV_FR123 = replace(
    S21_PLUS_HYDRO, target=S21_PLUS_HYDRO_HV.target, selector=S21_PLUS_HYDRO_HV.selector,
    label="S21+ Hydro HV FR-1.23", identifier="s21_plus_hydro_hv_fr123",
    receipt="S21-PLUS-HYDRO-HV-FR123-BOOT-INPUTS.json",
    schema="dcentos.s21-plus-hydro-hv-fr123-offline-authenticated-merged-stock-inputs/v1",
    hydro_variant=StockVariantWitness(
        "APW11G0", "8293db342c963188e7b21ed72085732393bc21a7f67db54712f3e1cf6b6d9a5b",
        "994ad9293e3999a24a48eb96ccf45b049afedbef1d9591a9c5db94df03cc95b5",
    ),
)
S21E_HYDRO = StockBootProfile(
    target="am2-s21e-hydro", subtype="zynq7007_HHB70801", source_bytes=31518194,
    source_sha256="4c8343588ec93ce2395f0ea2fd2cb1d40d2cb88ff222d4d9f91f556a443ba660",
    release="20251016", label="S21e Hydro FR-1.42", identifier="s21e_hydro_fr142",
    receipt="S21E-HYDRO-FR142-BOOT-INPUTS.json",
    schema="dcentos.s21e-hydro-fr142-offline-authenticated-merged-stock-inputs/v1",
    selector="HHB70801",
    merge=StockMergeMember(
        size_bytes=18170354, sha256="2c63387f2d5980f6f70dfcd7da2c3bb46eddfc05ff2748435a7dfcf9315a693d",
        board_label="Antminer S21e Hyd.", inner_offset=16384,
    ),
)
_H6_HELD = HELD_XILINX_MEDIA["am2-xil-s21e-xp-hydro"]
S21E_XP_HYDRO_H6 = StockBootProfile(
    target=_H6_HELD.board_target, subtype="zynq7007_HHB70XXX", source_bytes=_H6_HELD.size_bytes,
    source_sha256=_H6_HELD.sha256, release=_H6_HELD.expected_firmware_version,
    label="S21e XP Hydro H6 20250106", identifier="s21e_xp_hydro_h6",
    receipt="S21E-XP-HYDRO-H6-BOOT-INPUTS.json", schema="dcentos.s21e-xp-hydro-h6-offline-authenticated-stock-inputs/v1",
    selector="H6HB70602",
)
S21E_XP_HYDRO_H6_FR156 = StockBootProfile(
    target=S21E_XP_HYDRO_H6.target, subtype=S21E_XP_HYDRO_H6.subtype, source_bytes=18148362,
    source_sha256="7efcb55bc43bb3d3ae62c58f4b4e0180d53ddca583babcd26b0cb5678424f058",
    release="20260227", label="S21e XP Hydro H6 FR-1.56", identifier="s21e_xp_hydro_h6_fr156",
    receipt="S21E-XP-HYDRO-H6-FR156-BOOT-INPUTS.json",
    schema="dcentos.s21e-xp-hydro-h6-fr156-offline-authenticated-stock-inputs/v1",
    selector=S21E_XP_HYDRO_H6.selector,
)
U3S21EXPH = StockBootProfile(
    target="am2-u3s21exph", subtype="zynq7007_HHB70XXX", source_bytes=18159226,
    source_sha256="861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5",
    release="20260202", label="U3S21EXPH FR-1.76", identifier="u3s21exph",
    receipt="U3S21EXPH-BOOT-INPUTS.json", schema="dcentos.u3s21exph-offline-authenticated-stock-inputs/v1",
)
T21_SOURCE = "FR-1.20(251113-T21).bmu"
T21 = StockBootProfile(
    target="t21-xil", subtype="zynq7007_BHB6870X", source_bytes=46856380,
    source_sha256="d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
    release="20251113", label="T21 Zynq FR-1.20", identifier="t21_zynq_fr120",
    receipt="T21-ZYNQ-FR120-BOOT-INPUTS.json",
    schema="dcentos.t21-zynq-fr120-offline-authenticated-stock-inputs/v1",
    selector="BHB6870X", merge=StockMergeMember(
        size_bytes=18160450, sha256="19bb2be829d0f18c53e1d821b9f7d4dc996bbe833b36dd4fa6e074452b012f25",
        board_label="Antminer T21", inner_offset=15954944,
    ),
)
_PROFILES = {profile.target: (profile,) for profile in (
    S21_HYDRO, S21_XP_HYDRO, S21E_XP_HYDRO_H6, S19_XP_PLUS_HYDRO, S19_PRO_HYDRO, U3S21EXPH,
    S21_PLUS_HYDRO, S21E_HYDRO, S19_PRO_PLUS_HYDRO, S19_XP_HYDRO, S19E_XP_HYDRO, T19_PRO_HYDRO, T19_HYDRO, S19_HYDRO,
    S19A, S19A_PRO, S19I, S19_88, S19J, S19_XP, S19J_XP, S19J_PRO_PIC, S19J_PRO_PLUS,
    S21_XP_HYDRO_HV, S21_PLUS_HYDRO_HV, T21, *S19_NOPIC_STOCK_INPUTS,
)}
_PROFILES[S21_PLUS_HYDRO.target] += (S21_PLUS_HYDRO_20250219, S21_PLUS_HYDRO_FR1135)
_PROFILES[S21_PLUS_HYDRO_HV.target] += (S21_PLUS_HYDRO_HV_FR123,)
_PROFILES[S19_XP_HYDRO.target] += (S19_XP_HYDRO_20230908,)
_PROFILES[S21_XP_HYDRO.target] += (S21_XP_HYDRO_20241011,)
_PROFILES[S21E_XP_HYDRO_H6.target] += (S21E_XP_HYDRO_H6_FR156,)
_PROFILES[S21_HYDRO.target] += (S21_HYDRO_20240519,)
_PROFILES[S19_PRO_HYDRO.target] += (S19_PRO_HYDRO_20230308,)
_PROFILES[S19J_XP.target] += (S19J_XP_20241013,)
SUPPORTED_TARGETS = tuple(_PROFILES)


def stock_hashboard_selectors(target):
    """List the corroborated selectors across qualified releases for this target."""
    selectors = {}
    for profile in _PROFILES.get(target, ()):
        if witness := hydro_stock_topology.PROFILES.get(profile.identifier):
            selectors.update(dict.fromkeys(witness.selectors))
    return tuple(selectors)


class BootInputExportError(ValueError):
    """Report that an ordinary output directory may contain a partial export."""

    def __init__(self, error, *, output_created):
        super().__init__(str(error))
        self.output_created = output_created


def _pin(data):
    return {"bytes": len(data), "sha256": sha256(data).hexdigest()}


class _StockSnapshot:
    """Immutable input for read-only stock inspection without Linux dirfds."""

    label = "stock BMU"

    def __init__(self, source, maximum):
        self.path, self.directories = direct_path(Path(source).expanduser(), label=self.label)
        self.metadata = ordinary._metadata(direct_path_stat(self.path, label=self.label))
        self.raw = read_regular_snapshot(self.path, maximum, label=self.label)
        pin = _pin(self.raw)
        self.size, self.sha = pin["bytes"], pin["sha256"]
        self.check()

    def chunks(self, start=0, stop=None):
        stop = self.size if stop is None else stop
        ordinary._need(0 <= start <= stop <= self.size, "Stock BMU snapshot read range is out of bounds")
        if start < stop:
            yield self.raw[start:stop]

    def check(self):
        for path, previous in self.directories.items():
            ordinary._need(os.path.samestat(previous, direct_path_stat(path, label=self.label)),
                           "Stock BMU directory changed during inspection")
        ordinary._need(ordinary._metadata(direct_path_stat(self.path, label=self.label)) == self.metadata,
                       "Stock BMU source changed during inspection")


def _selected_inner_bmu(held, merge, subtype, *, family="Zynq"):
    # Read both the table and the permitted extent from the source already pinned.
    if isinstance(held, _StockSnapshot):
        parent = parse_bmu(held.path, snapshot=held.raw)
    else:
        parent = parse_bmu(Path(f"/proc/self/fd/{held.fd}"))
    matches = [record for record in parent.partitions if record.variant_name == subtype]
    ordinary._need(len(matches) == 1, f"Exactly one qualified {family} record required in the pinned stock merge")
    record = matches[0]
    ordinary._need(record.hw_version == merge.board_label and record.filename == "update.bmu"
                   and record.bmu_offset == merge.inner_offset and record.part_size == merge.size_bytes,
                   f"Qualified {family} record label or extent differs in the pinned stock merge")
    selected = b"".join(held.chunks(record.bmu_offset, record.bmu_offset + record.part_size))
    ordinary._need(_pin(selected) == merge.pin, f"Qualified {family} inner BMU differs from its independent pin")
    return selected, {**merge.pin, "offset": record.bmu_offset, "variant": subtype, "board_label": merge.board_label}


def _open_release(source, profiles, resources):
    source = ordinary._canonical(Path(source).expanduser())
    parent = ordinary._Directory(source.parent)
    resources.append(parent)
    source_size = os.stat(source.name, dir_fd=parent.fd, follow_symlinks=False).st_size
    maximum = source_size if any(profile.source_bytes == source_size for profile in profiles) else MAX_BMU_BYTES
    held = ordinary._File(parent, source.name, max(MAX_BMU_BYTES, maximum))
    resources.append(held)
    return held, _qualified_profile(held, profiles)


def _qualified_profile(held, profiles):
    pin = {"bytes": held.size, "sha256": held.sha}
    for profile in profiles:
        if pin == profile.source_pin:
            return profile
    labels = " or ".join(profile.label for profile in profiles)
    raise ValueError(f"Exact qualified {labels} package bytes are required")


def _authenticate(held, profile):
    if profile.merge is None:
        raw = b"".join(held.chunks())
        ordinary._need(_pin(raw) == profile.source_pin, "Complete source snapshot readback differs")
    else:
        ordinary._need({"bytes": held.size, "sha256": held.sha} == profile.source_pin,
                      "Complete outer stock release pin required before selecting the Zynq extent")
        raw, selected_inner = _selected_inner_bmu(held, profile.merge, profile.subtype)
    legacy_type = profile.legacy_header_miner_type
    with tempfile.TemporaryDirectory(prefix="zynq-stock-first-party-") as temporary:
        snapshot = Path(temporary) / "source.bmu"
        with snapshot.open("xb") as copy:
            copy.write(raw)
        # These exact legacy bytes predate the hashed model-type field.
        signature = verify_bmu(snapshot, miner_type=profile.subtype if legacy_type is None else None,
                               root_key_ids=["s21-hyd"])
        verified = signature.single_bmu
        expected_version = profile.release if profile.header_firmware_version is None else profile.header_firmware_version
        ordinary._need(snapshot.read_bytes() == raw and signature.overall_status() == "PASS_SINGLE_BMU"
                       and verified is not None and verified.chain_ok()
                       and (verified.miner_type_match is True if legacy_type is None else
                            verified.miner_type_header_hash == int.from_bytes(legacy_type, "little"))
                       and verified.root_key_id == "s21-hyd" and verified.firmware_version == expected_version,
                       f"Independently rooted {profile.label} stock signature chain required")

    structural = inspect_zynq_bmu_boot(raw, check_bootgen_signatures=True)
    header = BmuSingleHeader.from_bytes(raw[:2048])
    members = {}
    for member in header.files:
        if member.name not in ROLES:
            continue
        ordinary._need(member.name not in members, "Duplicated stock boot role")
        members[member.name] = raw[member.data_offset:member.data_offset + member.size]
        members[member.name + ".sig"] = raw[member.sig_offset:member.sig_offset + 256]
        ordinary._need(len(members[member.name]) == member.size and len(members[member.name + ".sig"]) == 256,
                       "Truncated stock boot role or signature")
    ordinary._need(all(name in members for name in ROLES), "Three signed first-stage boot roles required")
    kernel = parse_uboot_legacy_image(members["uImage"])
    ordinary._need((kernel.os_id, kernel.architecture_id, kernel.image_type_id, kernel.compression_id) == (5, 2, 2, 0),
                   "Exact ARM legacy stock kernel envelope required")
    members["stock-kernel.zImage"] = kernel.payload
    members["miner.pem"] = header.miner_pem
    members["miner.pem.sig"] = header.pem_signature
    document = {
        "schema": profile.schema, "board_target": profile.target, "stock_subtype": profile.subtype,
        "stock_release": profile.release, "source_bmu": profile.source_pin,
        "model_selection_uses_exact_qualified_release_digest": True,
        "bundled_root": verified.root_key_id,
        "whole_container_and_component_signatures_verified": profile.merge is None,
        "files": {name: _pin(body) for name, body in sorted(members.items())},
        "derived_kernel_evidence": {"member": "uImage", "outer_header_bytes": 64,
                                    "original_signature_member": "uImage.sig"},
        "excluded_stock_components": [item.name for item in header.files if item.name not in ROLES],
        "bootgen_embedded_key_verification": structural["bootgen"]["verification_status"],
        "bootgen_verified_signature_count": structural["bootgen"]["signature_cryptographically_verified_count"],
        "proof_scope": "authenticated ordinary stock boot inputs", "device_contact": "none", "network_contact": "none",
        "boot_or_install_authority": False, "physical_controller_identity_verified": False,
    }
    if profile.header_firmware_version is not None:
        document["stock_header_firmware_version"] = verified.firmware_version
    if legacy_type is not None:
        legacy_label = legacy_type.rstrip(b"\0").decode("latin-1")
        if legacy_label.isascii() and legacy_label.isprintable():
            document["stock_legacy_header_miner_type"] = legacy_label
        else:
            document["stock_legacy_header_miner_type_hex"] = legacy_type.hex()
    if profile.merge is not None:
        document.update(outer_merge_custody_verified=True, selected_inner_bmu=selected_inner,
                        selected_inner_bmu_and_component_signatures_verified=True)
    if profile.selector is not None:
        document["held_release_board_selector"] = profile.selector
    if profile == T21:
        minerfs = [member for member in header.files if member.name == "minerfs.image.gz"]
        ordinary._need(len(minerfs) == 1, "Exactly one signed T21 stock miner filesystem is required")
        member, = minerfs
        document["t21_stock_topology"] = t21_stock_topology.read_from_zynq(
            raw[member.data_offset:member.data_offset + member.size],
        )
    if witness := hydro_stock_topology.PROFILES.get(profile.identifier):
        minerfs = [member for member in header.files if member.name == "minerfs.image.gz"]
        ordinary._need(len(minerfs) == 1, f"Exactly one signed {profile.label} miner filesystem is required")
        member, = minerfs
        document["stock_hashboard_topology"] = hydro_stock_topology.read_from_zynq(
            raw[member.data_offset:member.data_offset + member.size], witness, profile.label,
        )
    if variant := profile.hydro_variant or profile.nopic_variant:
        minerfs = [member for member in header.files if member.name == "minerfs.image.gz"]
        ordinary._need(len(minerfs) == 1, "Exactly one signed miner filesystem is required for this stock variant")
        member = minerfs[0]
        ordinary._need(sha256(raw[member.data_offset:member.data_offset + member.size]).hexdigest()
                       == variant.minerfs_sha256, "Signed variant miner filesystem differs from its independent pin")
        facts = {
            "original_psu_from_publisher": variant.original_psu_from_publisher,
            "signed_minerfs_sha256": variant.minerfs_sha256,
            "stock_topology_sha256": variant.topology_sha256,
        }
        if profile.nopic_variant:
            document["nopic_variant_evidence"] = {**facts, "stock_hashboard_selectors": list(variant.hashboard_ids)}
        else:
            document["hydro_variant_evidence"] = {**facts, "stock_hashboard_selector": profile.selector}
    held.check()
    return document, members


def authenticate_profile(profile, source, resources):
    held, profile = _open_release(source, (profile,), resources)
    report, members = _authenticate(held, profile)
    return held, report, members


_PENDING_RECEIPT = ".stock-boot-inputs.pending"


def _compare(directory, members, resources, *, other_names=(), previous_receipt=None):
    expected_names = set(members).union(other_names)
    ordinary._need(set(os.listdir(directory.fd)) == expected_names, "Ordinary stock boot-input namespace differs")
    verified = []
    for name, body in members.items():
        selected = ordinary._File(directory, name, len(body))
        resources.append(selected)
        actual = {"bytes": selected.size, "sha256": selected.sha}
        ordinary._need(actual == _pin(body) or previous_receipt == (name, actual),
                       "Published boot-input bytes differ: " + name)
        verified.append(selected)
    for selected in verified:
        selected.check()
    directory.check()
    ordinary._need(set(os.listdir(directory.fd)) == expected_names, "Stock boot-input namespace changed during readback")
    return verified


_ADDITIVE_TOPOLOGY_FIELDS = {"t21_stock_topology", "stock_hashboard_topology"}


def _historical_receipt(report):
    # Exact earlier exports predate parsed topology. The caller freshly
    # authenticates the BMU and derives the topology from the signed bytes.
    if _ADDITIVE_TOPOLOGY_FIELDS.intersection(report):
        return ordinary._encoded({key: value for key, value in report.items()
                                  if key not in _ADDITIVE_TOPOLOGY_FIELDS})
    return None


def _verify_export(directory, members, report, receipt_name, resources):
    historical = _historical_receipt(report)
    previous_receipt = (receipt_name, _pin(historical)) if historical is not None else None
    return _compare(directory, {**members, receipt_name: ordinary._encoded(report)}, resources,
                    previous_receipt=previous_receipt)


def _existing_prefixes(directory, members, receipt_name, receipt, marker):
    existing = set(os.listdir(directory.fd))
    expected = {**members, receipt_name: receipt, _PENDING_RECEIPT: marker}
    ordinary._need(existing <= set(expected), "Unexpected existing stock boot-input filenames")
    prefixes = {}
    for name in sorted(existing):
        body = expected[name]
        prefixes[name] = ordinary._verified_existing_prefix(
            directory, name, len(body), _pin(body)["sha256"], partial(ordinary._bytes_chunks, body),
        )
    return prefixes


def _receipt_marker(receipt):
    return sha256(receipt).hexdigest().encode("ascii") + b"\n"


def _finish_export(directory, parent, source_file, members, receipt_name, receipt, resources, *,
                   resume, historical=None):
    import fcntl

    try:
        fcntl.flock(directory.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        raise ValueError("Stock boot-input output directory is already in use") from error

    marker = _receipt_marker(receipt)
    prefixes = {}
    if resume:
        try:
            prefixes = _existing_prefixes(directory, members, receipt_name, receipt, marker)
        except ValueError:
            if historical is None:
                raise
            historical_marker = _receipt_marker(historical)
            prefixes = _existing_prefixes(directory, members, receipt_name, historical, historical_marker)
            receipt, marker = historical, historical_marker
    output = {**members, receipt_name: receipt}
    already_complete = (
        len(prefixes) == len(output)
        and all(name in prefixes and prefixes[name].st_size == len(body) for name, body in output.items())
    )
    if already_complete:
        _compare(directory, output, resources)
    else:
        source_file.check()
        ordinary._complete_copy_file(directory, _PENDING_RECEIPT, len(marker),
                                     partial(ordinary._bytes_chunks, marker), prefixes.get(_PENDING_RECEIPT))
        # Keep the authenticated release binding durable before creating any new role.
        pending, = _compare(
            directory, {_PENDING_RECEIPT: marker}, resources,
            other_names=set(prefixes) - {_PENDING_RECEIPT},
        )
        ordinary._sync_resumed_files((pending,), prefixes)
        os.fsync(directory.fd)
        os.fsync(parent.fd)

        for name, body in members.items():
            ordinary._complete_copy_file(directory, name, len(body),
                                         partial(ordinary._bytes_chunks, body), prefixes.get(name))
        staged = _compare(
            directory, members, resources, other_names=(
                (_PENDING_RECEIPT, receipt_name) if receipt_name in prefixes else (_PENDING_RECEIPT,)
            ),
        )
        ordinary._sync_resumed_files(staged, prefixes)
        source_file.check()
        os.fsync(directory.fd)
        ordinary._complete_copy_file(directory, receipt_name, len(receipt),
                                     partial(ordinary._bytes_chunks, receipt), prefixes.get(receipt_name))
        verified = _compare(directory, output, resources, other_names=(_PENDING_RECEIPT,))
        ordinary._sync_resumed_files(verified, prefixes)
        source_file.check()
        os.fsync(directory.fd)
        pending.check()
        os.unlink(_PENDING_RECEIPT, dir_fd=directory.fd)
        os.fsync(directory.fd)
        ordinary._need(set(os.listdir(directory.fd)) == set(output), "Stock boot-input namespace changed at completion")
        for item in verified:
            item.check()
    return {
        "existing_output_reused": True, "already_complete": already_complete,
        "retained_prefix_bytes": {name: value.st_size for name, value in prefixes.items()},
    } if resume else {}


def _produce(source, directory, action, *, profiles, authenticate=None):
    output_created = False
    outcome = {}
    try:
        ordinary._need(action in ("inspect", "export", "resume", "verify"), "Choose inspect, export, resume or verify")
        anchored = ordinary._backend_available()
        ordinary._need(anchored or action == "inspect",
                       "Stock boot-input export, resume and output verification require the Linux anchored-file backend")
        if action != "inspect":
            directory = ordinary._canonical(Path(directory).expanduser())
        ordinary._need(action != "export" or not directory.exists(), "Select a new ordinary boot-input output directory")
        ordinary._need(action != "resume" or directory.is_dir(), "Select the existing ordinary boot-input export to resume")
        with ordinary._resources() as resources:
            if anchored:
                source_file, profile = _open_release(source, profiles, resources)
            else:
                maximum = max(MAX_BMU_BYTES, *(profile.source_bytes for profile in profiles))
                source_file = _StockSnapshot(source, maximum)
                profile = _qualified_profile(source_file, profiles)
            verify = _authenticate if authenticate is None else authenticate
            report, members = verify(source_file, profile)
            receipt_name = profile.receipt
            if action != "inspect":
                if action in ("export", "resume"):
                    receipt = ordinary._encoded(report)
                    parent = ordinary._Directory(directory.parent)
                    resources.append(parent)
                    info = os.fstat(parent.fd)
                    ordinary._need(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
                                   "Owned output directory parent required")
                    parent.check()
                    if action == "export":
                        os.mkdir(directory.name, 0o700, dir_fd=parent.fd)
                        output_created = True
                    selected = ordinary._Directory(directory, parent=parent)
                    resources.append(selected)
                    outcome = _finish_export(
                        selected, parent, source_file, members, receipt_name, receipt, resources,
                        resume=action == "resume",
                        historical=_historical_receipt(report) if action == "resume" else None,
                    )
                else:
                    selected = ordinary._Directory(directory)
                    resources.append(selected)
                    _verify_export(selected, members, report, receipt_name, resources)
            source_file.check()
    except (OSError, ValueError) as error:
        if action == "export":
            raise BootInputExportError(error, output_created=output_created) from error
        raise
    return {"state": profile.success_state, "action": action, "directory": str(directory) if directory is not None else None,
            "original_bmu_reauthenticated": report.get("whole_container_and_component_signatures_verified", True),
            "output_readback_matches": action != "inspect", "receipt": report, **outcome}


def process_stock_boot_inputs(target, source, action, directory=None):
    """Run an exact installed profile without accessing a target device."""
    profiles = _PROFILES.get(target)
    ordinary._need(profiles is not None, "Choose one exact supported Zynq boot-input target")
    return _produce(source, directory, action, profiles=profiles)
