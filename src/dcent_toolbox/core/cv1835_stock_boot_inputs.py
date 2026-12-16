# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate and read back exact ordinary-file Cvitek stock boot inputs."""

from dataclasses import dataclass, replace
import gzip
from io import BytesIO
import json
from pathlib import Path
import stat
import tempfile

from dcent_toolbox.bmu import BmuSingleHeader, verify_bmu

from . import current_sd_copy as ordinary, t21_stock_topology
from .am2_xilinx_payload_codec import _parse_newc
from .cv1835_overlay_author import Cv1835AuthorError, _verify_weld, _walk_first_member_end
from .fit_image import analyze_fit_image
from .zynq_stock_boot_inputs import ROLES, StockBootProfile, StockMergeMember, _pin, _produce, _selected_inner_bmu


S21_PLUS_HYDRO = StockBootProfile(
    target="cv1835-s21plus-hydro",
    subtype="CVCtrl_H6HB70701",
    source_bytes=30915580,
    source_sha256="9a8e5c90639c48ffbfc723f9423d81ba4c24031ee9366de130214977b3fd0e1e",
    release="20250219",
    label="S21+ Hydro Cvitek February 2025",
    identifier="s21_plus_hydro_cv1835_20250219",
    receipt="S21-PLUS-HYDRO-CV1835-20250219-BOOT-INPUTS.json",
    schema="dcentos.s21-plus-hydro-cv1835-20250219-offline-authenticated-merged-stock-inputs/v1",
    selector="H6HB70701",
    merge=StockMergeMember(
        size_bytes=12736616,
        sha256="de227bebfb81974d26dc6e111674b143b0e1eb0f114389a3282d458b4d47769e",
        board_label="Antminer S21+ Hyd.",
        inner_offset=16384,
    ),
)
S19J_XP = StockBootProfile(
    target="cv1835-s19jxp",
    subtype="CVCtrl_BHB56XXX",
    source_bytes=45943529,
    source_sha256="5e27809fabb9a687d1da4c53132d0dd017f63e8b29e822c834f3b24b851a5427",
    release="20250213",
    label="S19j XP Cvitek February 2025",
    identifier="s19j_xp_cv1835_20250213",
    receipt="S19J-XP-CV1835-20250213-BOOT-INPUTS.json",
    schema="dcentos.s19j-xp-cv1835-20250213-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB56XXX",
    merge=StockMergeMember(
        size_bytes=12697241,
        sha256="43187761219ad46e268b8fbc1045dafdcb5092dae823665477d16a9c66dada96",
        board_label="Antminer S19j XP",
        inner_offset=15117312,
    ),
)
S19J_XP_SOURCE = "Antminer-S19j-XP-merge-release-20250214022253.bmu"
S19_XP = StockBootProfile(
    target="cv1835-s19xp",
    subtype="CVCtrl_BHB56XXX",
    source_bytes=48129170,
    source_sha256="caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2",
    release="20250207",
    label="S19 XP Cvitek February 2025",
    identifier="s19_xp_cv1835_20250207",
    receipt="S19-XP-CV1835-20250207-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-cv1835-20250207-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB56XXX",
    merge=StockMergeMember(
        size_bytes=12696969,
        sha256="6c1e4b7e252a62949d287d5f5dda6b0b9df5d5372c3b91a9c19245adf9336e76",
        board_label="Antminer S19 XP",
        inner_offset=15119360,
    ),
)
S19_XP_SOURCE = "Antminer-S19-XP-merge-release-20250208020137.bmu"
_DECEMBER_2022_CV_PART_BYTES = 12568671
_DECEMBER_2022_CV_PART_SHA256 = "5a8312ec4c55639e6c3a05ad5828079e3b54ee08c55798b12e03b5783bdf34d7"
S19_FAMILY = StockBootProfile(
    target="cv1835-s19",
    subtype="CVCtrl_BHB42XXX",
    source_bytes=155379647,
    source_sha256="b1af3d886e5862f9d7c5f054cc04a225c9f02975d9ae63ab1aa298d3051a7b0a",
    release="20221227",
    label="S19 Cvitek BHB42XXX December 2022",
    identifier="s19_cv1835_bhb42xxx_20221227",
    receipt="S19-CV1835-BHB42XXX-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19-cv1835-bhb42xxx-20221227-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX",
    header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=_DECEMBER_2022_CV_PART_BYTES,
        sha256=_DECEMBER_2022_CV_PART_SHA256,
        board_label="Antminer S19",
        inner_offset=16384,
    ),
)
S19_FAMILY_SOURCE = "Antminer-S19-merge-release-20221227070716.bmu"
S19_PRO_SOURCE = "Antminer-S19-Pro-merge-release-20221226124238.bmu"
S19_PRO = StockBootProfile(
    target="cv1835-s19pro", subtype="CVCtrl_BHB42XXX", source_bytes=72159729,
    source_sha256="3df0d3b4be2079855e0901d3f0b3b5967dcc87ace00105c1a832ddc1821c529c",
    release="20221226", label="S19 Pro Cvitek December 2022", identifier="s19_pro_cv1835_20221226",
    receipt="S19-PRO-CV1835-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19-pro-cv1835-20221226-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX", header_firmware_version="", merge=StockMergeMember(
        size_bytes=_DECEMBER_2022_CV_PART_BYTES, sha256=_DECEMBER_2022_CV_PART_SHA256,
        board_label="Antminer S19 Pro", inner_offset=17980687,
    ),
)
S19J_PRO_A = StockBootProfile(
    target="cv1835-s19jproa",
    subtype="CVCtrl_BHB42XXX",
    source_bytes=95805831,
    source_sha256="59d92bf5975e739da60338b2c31960fb7dba6c95cba560c6346a186b3dc4ec48",
    release="20221226",
    label="S19j Pro-A Cvitek December 2022",
    identifier="s19j_pro_a_cv1835_20221226",
    receipt="S19J-PRO-A-CV1835-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-a-cv1835-20221226-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX",
    header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=_DECEMBER_2022_CV_PART_BYTES,
        sha256=_DECEMBER_2022_CV_PART_SHA256,
        board_label="Antminer S19j Pro-A",
        inner_offset=16384,
    ),
)
S19J_PRO = StockBootProfile(
    target="cv1835-s19jpro",
    subtype=S19J_PRO_A.subtype,
    source_bytes=137416061,
    source_sha256="47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5",
    release="20221226",
    label="S19j Pro Cvitek December 2022",
    identifier="s19j_pro_cv1835_20221226",
    receipt="S19J-PRO-CV1835-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-cv1835-20221226-offline-authenticated-merged-stock-inputs/v1",
    selector=S19J_PRO_A.selector,
    header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=_DECEMBER_2022_CV_PART_BYTES,
        sha256=_DECEMBER_2022_CV_PART_SHA256,
        board_label="Antminer S19j Pro",
        inner_offset=16384,
    ),
)
S19J_PRO_A_SOURCE = "Antminer-S19j-Pro-A-merge-release-20221226011726.bmu"
S19J_PRO_SOURCE = "Antminer-S19j-Pro-merge-release-20221226125147.bmu"
S19J_PRO_PLUS = StockBootProfile(
    target="cv1835-s19jproplus",
    subtype="CVCtrl_BHB42XXX",
    source_bytes=43413715,
    source_sha256="269e131528c342f93dd44989ec9b2fe4ad3b4cf2af3935067179b867c9d8b5f8",
    release="20230628",
    label="S19j Pro+ Cvitek June 2023",
    identifier="s19j_pro_plus_cv1835_20230628",
    receipt="S19J-PRO-PLUS-CV1835-20230628-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-plus-cv1835-20230628-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX",
    header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=12576139,
        sha256="a3b0d40678955129c2cd42c954662641863e59173e9e21f38184858432366b8a",
        board_label="Antminer S19j Pro+",
        inner_offset=16384,
    ),
)
S19_XP_HYDRO = StockBootProfile(
    target="cv1835-s19xp-hydro",
    subtype="CVCtrl_HHB56XXX",
    source_bytes=30881274,
    source_sha256="1c1ceb5f74cf12b851e7e3c5d00b799bb3c8ec0686a03b0baf7fb422cdea4a3b",
    release="20240923",
    label="S19 XP Hydro Cvitek September 2024",
    identifier="s19_xp_hydro_cv1835_20240923",
    receipt="S19-XP-HYDRO-CV1835-20240923-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-hydro-cv1835-20240923-offline-authenticated-merged-stock-inputs/v1",
    selector="HHB56XXX",
    merge=StockMergeMember(
        size_bytes=12721226,
        sha256="ed20992e06f31ac208ddf804b10741e44249df7a66a099666282f97a7d885396",
        board_label="Antminer S19 XP Hyd.",
        inner_offset=16384,
    ),
)
S19_XP_HYDRO_20230908 = StockBootProfile(
    target=S19_XP_HYDRO.target,
    subtype=S19_XP_HYDRO.subtype,
    source_bytes=30622225,
    source_sha256="c7bfc733c3d2208446ad1068048ea72705337b6049dda4c4422b004c25dfd1fe",
    release="20230908",
    label="S19 XP Hydro Cvitek September 2023",
    identifier="s19_xp_hydro_cv1835_20230908",
    receipt="S19-XP-HYDRO-CV1835-20230908-BOOT-INPUTS.json",
    schema="dcentos.s19-xp-hydro-cv1835-20230908-offline-authenticated-merged-stock-inputs/v1",
    selector=S19_XP_HYDRO.selector,
    header_firmware_version="",
    merge=StockMergeMember(
        size_bytes=12592106,
        sha256="9a070c34048fdb7f4a0b100f4834f1f972a3a2694cefa442dca2c01f7020bc16",
        board_label="Antminer S19 XP Hyd.",
        inner_offset=18030119,
    ),
)
S19J_PRO_PLUS_SOURCE = "Antminer-S19j-Pro+-merge-release-20230628120953.bmu"
S19K_PRO_NOPIC_SOURCE = "FR-1.28(251010-S19k Pro).bmu"
S19J_PRO_NOPIC = replace(
    S19J_PRO, target="cv1835-s19jpro-nopic", label="S19j Pro NoPIC Cvitek December 2022",
    identifier="s19j_pro_nopic_cv1835_20221226", receipt="S19J-PRO-NOPIC-CV1835-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-nopic-cv1835-20221226-offline-authenticated-merged-stock-inputs/v1",
)
S19J_PRO_PLUS_NOPIC = replace(
    S19J_PRO_PLUS, target="cv1835-s19jpro-plus-nopic", label="S19j Pro Plus NoPIC Cvitek June 2023",
    identifier="s19j_pro_plus_nopic_cv1835_20230628",
    receipt="S19J-PRO-PLUS-NOPIC-CV1835-20230628-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-plus-nopic-cv1835-20230628-offline-authenticated-merged-stock-inputs/v1",
)
S19K_PRO_NOPIC = StockBootProfile(
    target="cv1835-s19kpro-nopic", subtype="CVCtrl_BHB56XXX",
    source_bytes=44604212, source_sha256="46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c",
    release="20251010", label="S19k Pro NoPIC Cvitek FR-1.28",
    identifier="s19k_pro_nopic_cv1835_fr128", receipt="S19K-PRO-NOPIC-CV1835-FR128-BOOT-INPUTS.json",
    schema="dcentos.s19k-pro-nopic-cv1835-fr128-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB56XXX", merge=StockMergeMember(
        size_bytes=12719884, sha256="5774e640df3547c7f59ab9604e61fd847f9621861c7362c1536f65629726cdbf",
        board_label="Antminer S19k Pro", inner_offset=31884328,
    ),
)
S19_XP_HYDRO_SOURCES = (
    "Antminer-S19-XP-Hyd.-merge-release-20240924062054.bmu",
    "Antminer-S19-XP-Hyd.-merge-release-20230908041025.bmu",
)
T21 = StockBootProfile(
    target="cv1835-t21", subtype="CVCtrl_BHB6870X", source_bytes=46856380,
    source_sha256="d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
    release="20251113", label="T21 Cvitek FR-1.20", identifier="t21_cv1835_fr120",
    receipt="T21-CV1835-FR120-BOOT-INPUTS.json",
    schema="dcentos.t21-cv1835-fr120-offline-authenticated-stock-inputs/v1",
    selector="BHB6870X", merge=StockMergeMember(
        size_bytes=12740986, sha256="0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
        board_label="Antminer T21", inner_offset=34115394,
    ),
)
# These files are inputs for the authenticated ordinary-file export.
_DECEMBER_2022_CV_P3 = (7896208, "bcc7c116a80c55a627cf787c5aeb58763685b26959c7b412098bfbeb1edb4a76")
_JUNE_2023_PRO_PLUS_P3 = (7903680, "bd79cd72e39db17a1c8174a912ba7d5d9761569663995911657da9a86a9fd5e0")
_STOCK_P3 = {
    S19_FAMILY: _DECEMBER_2022_CV_P3,
    S19_PRO: _DECEMBER_2022_CV_P3,
    S19J_PRO_A: _DECEMBER_2022_CV_P3,
    S19J_PRO: _DECEMBER_2022_CV_P3,
    S19J_PRO_NOPIC: _DECEMBER_2022_CV_P3,
    S19J_XP: (8024362, "83610d44a85866ff14a6d4b68073c7e65028b0144a3c6782cb25e2ede75a66d1"),
    S19_XP: (8024422, "ed41df11776bdb2308aa8b0e5da7fac70b1e9aa3494eaa0e5db26a82dd0e7fd9"),
    S19J_PRO_PLUS: _JUNE_2023_PRO_PLUS_P3,
    S19J_PRO_PLUS_NOPIC: _JUNE_2023_PRO_PLUS_P3,
    S19K_PRO_NOPIC: (8046889, "642ddcbe3ec797b193e8f6c6cbd0271d11cd8cfc3bd6227d3ad79f8be1e36faa"),
    S19_XP_HYDRO: (8048683, "806fb81473b276ac90020438a7c038645ca20eb109dadb64b01f78a6ece39ff6"),
    S19_XP_HYDRO_20230908: (7919643, "10b85fb3ac85b6c6219feb479aaf174f76228c5c9c6ea67bc03e7c9d58a3d044"),
    T21: (8068927, "5ebeb62559e18e53e3fa97d66d598238aadfc52615d8900508ac50f4b6a5a69e"),
}


@dataclass(frozen=True)
class CvitekTopology:
    asic: str
    chips_per_chain: int
    hashboards: tuple[str, ...]
    sources: tuple[tuple[str, str], ...]
    mixed_hashboard_selectors: tuple[str, ...] = ()
    address_interval: int = 2

    @property
    def selectors(self) -> tuple[str, ...]:
        return self.mixed_hashboard_selectors or self.hashboards


S21_PLUS_HYDRO_TOPOLOGY = CvitekTopology(
    "BM1370", 95, ("H6HB70701",),
    (("etc/topol.conf", "7edea76bd5140c749b4d95e16f726bdca0a8e25b1864c621a6be979c80e072b2"),),
    address_interval=1,
)
S19J_XP_TOPOLOGY = CvitekTopology(
    "BM1366", 110, ("BHB56804",),
    (("etc/topol.conf", "b98c5cdb35bd8da2916dee167feda52b48719accd777f136ef0f49758d89831b"),),
)
S19_XP_TOPOLOGY = CvitekTopology(
    "BM1366", 110, ("BHB56801",),
    (("etc/topol.conf", "1e69538130d44cd396f2fcc3dafa2b839a6e1a4a56bca5b9dcd8650687f7eb7a"),),
    mixed_hashboard_selectors=("BHB56801", "BHB56802"),
)
S19J_PRO_TOPOLOGY = CvitekTopology(
    "BM1362", 126, ("BHB42601", "BHB42621", "BHB42641"),
    (("etc/topol.conf", "61a6404ba73cbd81a178656f3677ecd111283984c8ce88d46e83614396d0ffe8"),),
)
S19J_PRO_PLUS_TOPOLOGY = CvitekTopology(
    "BM1362", 120, ("BHB42612",),
    (("etc/topol.conf", "2d9c21074d252e92a2b344c91948403b23c6c48f84aef1a7ed8c96736d524a85"),),
)
STOCK_TOPOLOGIES = {
    S19J_XP: S19J_XP_TOPOLOGY,
    S19_XP: S19_XP_TOPOLOGY,
    S19J_PRO: S19J_PRO_TOPOLOGY,
    S19J_PRO_PLUS: S19J_PRO_PLUS_TOPOLOGY,
}
NOPIC_STOCK_INPUTS = {
    S19J_PRO_NOPIC: (S19J_PRO_SOURCE, CvitekTopology(
        "BM1362", 126, ("BHB42603", "BHB42631", "BHB42651"),
        S19J_PRO_TOPOLOGY.sources,
    )),
    S19J_PRO_PLUS_NOPIC: (S19J_PRO_PLUS_SOURCE, S19J_PRO_PLUS_TOPOLOGY),
    S19K_PRO_NOPIC: (S19K_PRO_NOPIC_SOURCE, CvitekTopology(
        "BM1366", 77, ("BHB56902", "BHB56903", "BHB56907"), (
            ("etc/topol_BHB56902.conf", "5d94e70b7f436b9f17e556118b25a5f8893fc01018be9420772081160ddd0529"),
            ("etc/topol_BHB56903.conf", "823084a4fdbc5ea554514262acbf242e1236ca74001ca23cf9f3d2d493d0c5df"),
            ("etc/topol_BHB56907.conf", "38bb2ab77779c77c583172747ad9d69eea1c806d98357d8262e105e6f836ddec"),
        ),
    )),
}
NOPIC_ORIGINAL_PSU = "APW121215d/e/f/g"
_PROFILES = {
    profile.target: (profile,)
    for profile in (S21_PLUS_HYDRO, S19J_XP, S19_XP, S19_FAMILY, S19_PRO, S19J_PRO_A, S19J_PRO, S19J_PRO_PLUS, S19_XP_HYDRO,
                    T21, *NOPIC_STOCK_INPUTS)
}
_PROFILES[S19_XP_HYDRO.target] += (S19_XP_HYDRO_20230908,)
SUPPORTED_TARGETS = tuple(_PROFILES)
ROOT_ID = "s19j-pro"


def _stock_topology(p3, witness):
    max_cpio = 24 * 1024**2
    with gzip.GzipFile(fileobj=BytesIO(p3)) as stream:
        cpio = stream.read(max_cpio + 1)
    ordinary._need(len(cpio) <= max_cpio, "Cvitek stock p3 exceeds its inspection limit")
    _, members = _parse_newc(cpio, selected=frozenset(path for path, _ in witness.sources))
    boards = {}
    pins = {}
    mixed = {}
    for path, expected in witness.sources:
        mode, data = members.get(path, (0, b""))
        pin = _pin(data)
        ordinary._need(stat.S_ISREG(mode) and pin["sha256"] == expected,
                       f"Exact authenticated Cvitek topology required for {path}")
        pins[path] = pin
        table = json.loads(data)
        for row in table.get("config", (table,)):
            model = row["machine"]
            if model not in witness.hashboards:
                continue
            asic, chain = row["asic"], row["chain"]
            ordinary._need(model not in boards and asic["asic_id"] == witness.asic
                           and asic["asic_addr_interval"] == witness.address_interval
                           and chain["chain_asic_num"] == witness.chips_per_chain,
                           f"Exact ASIC geometry required for {model}")
            if witness.mixed_hashboard_selectors:
                stock_names = row.get("mix_boardnames")
                ordinary._need(stock_names == list(witness.mixed_hashboard_selectors) and model in stock_names,
                               f"Exact Cvitek stock mixed-board selectors required for {model}")
                mixed = {"mixed_hashboard_selectors": stock_names, "mixed_hashboard_primary": model}
            boards[model] = {"asic": asic["asic_id"], "address_interval": asic["asic_addr_interval"],
                             "chips_per_chain": chain["chain_asic_num"], "declared_slots": chain["chain_num"],
                             "processor_literal": row["processor"]["type"], "stock_psu_family": row["power"]["type"],
                             "topology_path": path}
    ordinary._need(set(boards) == set(witness.hashboards), "Exact Cvitek stock hashboard roster required")
    return {"stock_hashboard_selectors": list(witness.selectors), "topology_members": pins,
            "stock_geometry": boards, **mixed}


def _authenticate(held, profile):
    ordinary._need({"bytes": held.size, "sha256": held.sha} == profile.source_pin,
                   "Complete outer stock release pin required before selecting the Cvitek extent")
    raw, selected = _selected_inner_bmu(held, profile.merge, profile.subtype, family="Cvitek")
    with tempfile.TemporaryDirectory(prefix="cv1835-stock-bmu-") as temporary:
        snapshot = Path(temporary) / "source.bmu"
        with snapshot.open("xb") as output:
            output.write(raw)
        result = verify_bmu(snapshot, miner_type=profile.subtype, root_key_ids=[ROOT_ID])
        verified = result.single_bmu
        header_release = profile.release if profile.header_firmware_version is None else profile.header_firmware_version
        ordinary._need(
            snapshot.read_bytes() == raw and result.overall_status() == "PASS_SINGLE_BMU"
            and verified is not None and verified.chain_ok() and verified.miner_type_match is True
            and verified.root_key_id == ROOT_ID and verified.firmware_version == header_release,
            f"Independently rooted {profile.label} stock signature chain required",
        )

    header = BmuSingleHeader.from_bytes(raw[:2048])
    ordinary._need(tuple(sorted(member.name for member in header.files)) == tuple(sorted(ROLES)),
                   "Exactly three qualified signed Cvitek stock roles required")
    members = {"miner.pem": header.miner_pem, "miner.pem.sig": header.pem_signature}
    for member in header.files:
        payload = raw[member.data_offset:member.data_offset + member.size]
        detached_signature = raw[member.sig_offset:member.sig_offset + 256]
        ordinary._need(len(payload) == member.size and len(detached_signature) == 256,
                       "Truncated Cvitek stock role or signature")
        members[member.name] = payload
        members[member.name + ".sig"] = detached_signature

    p3 = members["BOOT.bin"]
    try:
        if reference := _STOCK_P3.get(profile):
            p3_bytes = _walk_first_member_end(p3)
            p3_digest = _pin(p3)["sha256"]
            ordinary._need((p3_bytes, p3_digest) == reference, f"Exact {profile.label} stock p3 gzip role required")
        else:
            p3_digest, p3_bytes = _verify_weld(profile.target, p3, profile.subtype)
    except Cv1835AuthorError as error:
        raise ValueError(str(error)) from error
    ordinary._need(p3_bytes == len(p3), "Exact complete Cvitek stock p3 role required")
    ordinary._need(members["devicetree.dtb"].startswith(b"-----BEGIN PUBLIC KEY-----"),
                   "Expected the signed Cvitek PEM-format metadata slot")
    fit = analyze_fit_image(members["uImage"])
    held.check()
    receipt = {
        "schema": profile.schema,
        "board_target": profile.target,
        "stock_subtype": profile.subtype,
        "stock_release": profile.release,
        "source_bmu": profile.source_pin,
        "model_selection_uses_exact_qualified_release_digest": True,
        "bundled_root": verified.root_key_id,
        "whole_container_and_component_signatures_verified": False,
        "outer_merge_custody_verified": True,
        "selected_inner_bmu": selected,
        "selected_inner_bmu_and_component_signatures_verified": True,
        "held_release_board_selector": profile.selector,
        "files": {name: _pin(body) for name, body in sorted(members.items())},
        "role_contents": {
            "BOOT.bin": "stock p3 gzip member",
            "devicetree.dtb": "stock PEM-format metadata",
            "uImage": "U-Boot FIT with embedded kernel, ramdisk and DTBs",
        },
        "stock_p3_reference": {"bytes": p3_bytes, "sha256": p3_digest},
        "stock_fit": fit.to_dict(),
        "proof_scope": "authenticated ordinary stock boot inputs",
        "boot_or_install_authority": False,
        "physical_controller_identity_verified": False,
        "device_contact": "none",
        "network_contact": "none",
    }
    if profile.header_firmware_version is not None:
        receipt["signed_header_firmware_version"] = header_release
    if profile in NOPIC_STOCK_INPUTS:
        receipt["nopic_variant_evidence"] = {
            **_stock_topology(p3, NOPIC_STOCK_INPUTS[profile][1]), "original_psu_from_publisher": NOPIC_ORIGINAL_PSU,
        }
    if topology := STOCK_TOPOLOGIES.get(profile):
        receipt["stock_hashboard_topology"] = {
            **_stock_topology(p3, topology), "source_component": "BOOT.bin", "source_component_sha256": p3_digest,
        }
    if profile == T21:
        receipt["t21_stock_topology"] = t21_stock_topology.read_from_cvitek(p3)
    return receipt, members


def process_stock_boot_inputs(target, source, action, directory=None):
    """Run the exact Cvitek stock profile with regular files on the host."""
    profiles = _PROFILES.get(target)
    ordinary._need(profiles is not None, "Choose one exact supported Cvitek boot-input target")
    return _produce(source, directory, action, profiles=profiles, authenticate=_authenticate)
