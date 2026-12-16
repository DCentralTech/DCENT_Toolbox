# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate selected BBCtrl boot roles in a pinned OEM merge."""

from dataclasses import dataclass, replace
import json
from pathlib import Path
import stat
import tempfile

from dcent_toolbox.bmu import BmuSingleHeader, verify_bmu
from dcent_toolbox.bmu.verify import BITMAIN_BBCTRL_ROOT_PUBKEY_PEM
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.am3_bb_stock_recovery_auth import BMU_ROLES, ROOT_ID
from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip
from dcent_toolbox.core.stock_nand_writer_contract import BB_ROOT_PUBKEY_SHA256
from dcent_toolbox.core.uboot_legacy_image import parse_uboot_legacy_image
from dcent_toolbox.core.zynq_stock_boot_inputs import (
    StockBootProfile, StockMergeMember, StockVariantWitness, _pin, _produce, _selected_inner_bmu,
)

S19J_PRO_A = StockBootProfile(
    target="am3-bb-s19jpro-a",
    subtype="BBCtrl_BHB42601_A",
    source_bytes=95805831,
    source_sha256="59d92bf5975e739da60338b2c31960fb7dba6c95cba560c6346a186b3dc4ec48",
    release="20221226",
    label="S19j Pro-A BBCtrl December 2022",
    identifier="s19j_pro_a_bbctrl_20221226",
    receipt="S19J-PRO-A-BBCTRL-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-a-bbctrl-20221226-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42601_A",
    merge=StockMergeMember(
        size_bytes=10799654,
        sha256="c61ed5a7f71d122d3d41f5d7e49251803081fc7d4115e4edc751277bfc9c01fb",
        board_label="Antminer S19j Pro-A",
        inner_offset=66994402,
    ),
)
S19J_PRO_A_SOURCE = "Antminer-S19j-Pro-A-merge-release-20221226011726.bmu"
S19_PRO = StockBootProfile(
    target="am3-bb-s19pro",
    subtype="BBCtrl_BHB42XXX",
    source_bytes=72159729,
    source_sha256="3df0d3b4be2079855e0901d3f0b3b5967dcc87ace00105c1a832ddc1821c529c",
    release="20221226",
    label="S19 Pro BBCtrl December 2022",
    identifier="s19_pro_bbctrl_20221226",
    receipt="S19-PRO-BBCTRL-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19-pro-bbctrl-20221226-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX",
    merge=StockMergeMember(
        size_bytes=10799636,
        sha256="3bc44ce21d435f71dc4b2bcee491236c99350b1fa1bd9c9818925f397dac2dc9",
        board_label="Antminer S19 Pro",
        inner_offset=61360093,
    ),
)
S19_PRO_SOURCE = "Antminer-S19-Pro-merge-release-20221226124238.bmu"
S19_CLASSIC = StockBootProfile(
    target="am3-bb-s19-classic",
    subtype="BBCtrl_BHB42XXX",
    source_bytes=155379647,
    source_sha256="b1af3d886e5862f9d7c5f054cc04a225c9f02975d9ae63ab1aa298d3051a7b0a",
    release="20221227",
    label="Classic S19 BBCtrl December 2022",
    identifier="s19_classic_bbctrl_20221227",
    receipt="S19-CLASSIC-BBCTRL-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19-classic-bbctrl-20221227-offline-authenticated-merged-stock-inputs/v1",
    selector="BHB42XXX",
    merge=StockMergeMember(
        size_bytes=10799636,
        sha256="3bc44ce21d435f71dc4b2bcee491236c99350b1fa1bd9c9818925f397dac2dc9",
        board_label="Antminer S19",
        inner_offset=43395790,
    ),
)
S19_CLASSIC_SOURCE = "Antminer-S19-merge-release-20221227070716.bmu"
_BHB42_BBCTRL_MINERFS = "e0c09fe5a2eac3ef67994ea50556fdb01f4c7a858db5cb86e3ec7d710ab894d9"
_BHB42_2022_TOPOLOGY = "61a6404ba73cbd81a178656f3677ecd111283984c8ce88d46e83614396d0ffe8"
S19_88_HASHBOARD = "BHB42801"
_S19_88_MINERFS = "79c45376a0e3a71af71d9357ff4c83d1f8dbb55719c96f00f4d7671cae2c4879"
S19_88 = replace(
    S19_CLASSIC, target="am3-bb-s19-88", subtype=f"BBCtrl_{S19_88_HASHBOARD}", selector=S19_88_HASHBOARD,
    label="S19 (88) BBCtrl December 2022", identifier="s19_88_bbctrl_20221227",
    receipt="S19-88-BBCTRL-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19-88-bbctrl-20221227-offline-authenticated-merged-stock-inputs/v1",
    merge=StockMergeMember(
        size_bytes=10799635,
        sha256="245afbb9d2c783a75558c41c3dfceadafc4ddcbf54f8d54754b1a590a2e115ac",
        board_label="Antminer S19",
        inner_offset=54195426,
    ),
)
S19_88_NOPIC = replace(
    S19_CLASSIC, target="am3-bb-s19j-88-nopic", label="S19j 88 NoPIC BBCtrl December 2022",
    identifier="s19j_88_nopic_bbctrl_20221227", receipt="S19J-88-NOPIC-BBCTRL-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19j-88-nopic-bbctrl-20221227-offline-authenticated-stock-inputs/v1",
    nopic_variant=StockVariantWitness("APW121417b", _BHB42_BBCTRL_MINERFS, _BHB42_2022_TOPOLOGY,
                                      ("BHB42811", "BHB42821", "BHB42831")),
)
S19_126_NOPIC = replace(
    S19_CLASSIC, target="am3-bb-s19j-126-nopic", label="S19j 126 NoPIC BBCtrl December 2022",
    identifier="s19j_126_nopic_bbctrl_20221227", receipt="S19J-126-NOPIC-BBCTRL-20221227-BOOT-INPUTS.json",
    schema="dcentos.s19j-126-nopic-bbctrl-20221227-offline-authenticated-stock-inputs/v1",
    nopic_variant=StockVariantWitness("APW121215d/e/f/g", _BHB42_BBCTRL_MINERFS, _BHB42_2022_TOPOLOGY, ("BHB42841",)),
)
S19_NOPIC_STOCK_MODELS = {
    S19_88_NOPIC.target: "Antminer S19J88NoPic",
    S19_126_NOPIC.target: "Antminer S19J126NoPic",
}
S19J_PRO_NOPIC = StockBootProfile(
    target="am3-bb-s19jpro-nopic",
    subtype="BBCtrl_BHB42XXX",
    source_bytes=137416061,
    source_sha256="47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5",
    release="20221226",
    label="S19j Pro NoPIC BBCtrl December 2022",
    identifier="s19j_pro_nopic_bbctrl_20221226",
    receipt="S19J-PRO-NOPIC-BBCTRL-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-nopic-bbctrl-20221226-offline-authenticated-stock-inputs/v1",
    selector="BHB42XXX",
    merge=StockMergeMember(
        size_bytes=10799636,
        sha256="3bc44ce21d435f71dc4b2bcee491236c99350b1fa1bd9c9818925f397dac2dc9",
        board_label="Antminer S19j Pro",
        inner_offset=43395790,
    ),
    nopic_variant=StockVariantWitness(
        "APW121215d/e/f/g",
        _BHB42_BBCTRL_MINERFS,
        _BHB42_2022_TOPOLOGY,
        ("BHB42603", "BHB42631", "BHB42651"),
    ),
)
S19J_PRO_NOPIC_SOURCE = "Antminer-S19j-Pro-merge-release-20221226125147.bmu"
S19J_PRO_PIC = replace(
    S19J_PRO_NOPIC, target="am3-bb-s19jpro-pic", subtype="BBCtrl_BHB42601", selector="BHB42601",
    label="S19j Pro PIC BBCtrl December 2022", identifier="s19j_pro_pic_bbctrl_20221226",
    receipt="S19J-PRO-PIC-BBCTRL-20221226-BOOT-INPUTS.json",
    schema="dcentos.s19j-pro-pic-bbctrl-20221226-offline-authenticated-merged-stock-inputs/v1",
    merge=StockMergeMember(
        size_bytes=10799656,
        sha256="0e974d5b0b8e5e9388953d7171e1c3624e0d7f82a89522c2334db08763d13a7f",
        board_label="Antminer S19j Pro",
        inner_offset=66994402,
    ),
    nopic_variant=None,
)


@dataclass(frozen=True)
class MergedStockTopology:
    minerfs_sha256: str
    selectors: tuple[str, ...]


STOCK_TOPOLOGIES = {
    S19_88.target: MergedStockTopology(_S19_88_MINERFS, (S19_88_HASHBOARD,)),
    S19J_PRO_PIC.target: MergedStockTopology(
        "29657d8af5e6a6f3ff36a48401ac6a749dced47aec4c9f7ce8b066652b37d159",
        ("BHB42601", "BHB42621", "BHB42641"),
    ),
}
SD_FIRST_TARGETS = (S19_CLASSIC.target, S19_88.target, *S19_NOPIC_STOCK_MODELS, S19J_PRO_NOPIC.target, S19J_PRO_PIC.target)
PROFILES = {
    profile.target: profile
    for profile in (S19J_PRO_A, S19_PRO, S19J_PRO_NOPIC, S19J_PRO_PIC, S19_CLASSIC, S19_88, S19_88_NOPIC, S19_126_NOPIC)
}
SOURCE_BY_TARGET = {
    S19J_PRO_A.target: S19J_PRO_A_SOURCE, S19_PRO.target: S19_PRO_SOURCE,
    **dict.fromkeys((S19J_PRO_NOPIC.target, S19J_PRO_PIC.target), S19J_PRO_NOPIC_SOURCE),
    **dict.fromkeys((S19_CLASSIC.target, S19_88.target, *S19_NOPIC_STOCK_MODELS), S19_CLASSIC_SOURCE),
}
SUPPORTED_TARGETS = tuple(PROFILES)
BOOT_ROLES = ("BOOT.bin", "devicetree.dtb", "uImage")

_ROOT = BITMAIN_BBCTRL_ROOT_PUBKEY_PEM


def _authenticate(held, profile):
    ordinary._need(_pin(_ROOT)["sha256"] == BB_ROOT_PUBKEY_SHA256, "Pinned BBCtrl OEM public key required")
    ordinary._need({"bytes": held.size, "sha256": held.sha} == profile.source_pin,
                   "Exact complete BBCtrl merge pin required before selecting its record")
    raw, selected = _selected_inner_bmu(held, profile.merge, profile.subtype, family="BBCtrl")
    with tempfile.TemporaryDirectory(prefix="bbctrl-stock-bmu-") as temporary:
        snapshot = Path(temporary) / "source.bmu"
        with snapshot.open("xb") as copy:
            copy.write(raw)
        result = verify_bmu(snapshot, miner_type=profile.subtype, root_keys={ROOT_ID: _ROOT}, root_key_ids=[ROOT_ID])
        verified = result.single_bmu
        ordinary._need(
            result.overall_status() == "PASS_SINGLE_BMU" and verified is not None and verified.chain_ok()
            and verified.miner_type_match is True and verified.root_key_id == ROOT_ID and snapshot.read_bytes() == raw,
            f"Independently rooted {profile.label} stock signature chain required",
        )

    header = BmuSingleHeader.from_bytes(raw[:2048])
    ordinary._need(tuple(part.name for part in header.files) == BMU_ROLES, "Exact signed BBCtrl inventory required")
    members = {"miner.pem": header.miner_pem, "miner.pem.sig": header.pem_signature}
    for part in header.files:
        if part.name in BOOT_ROLES:
            body = raw[part.data_offset:part.data_offset + part.size]
            signature = raw[part.sig_offset:part.sig_offset + 256]
            ordinary._need(len(body) == part.size and len(signature) == 256, "Incomplete BBCtrl boot role")
            members[part.name] = body
            members[f"{part.name}.sig"] = signature
    kernel = parse_uboot_legacy_image(members["uImage"])
    ordinary._need((kernel.os_id, kernel.architecture_id, kernel.image_type_id, kernel.compression_id) == (5, 2, 2, 0),
                   "Expected a Linux ARM kernel in the uImage role")
    held.check()
    receipt = {
        "schema": profile.schema, "board_target": profile.target, "stock_subtype": profile.subtype,
        "stock_control_family": "BBCtrl", "stock_release": profile.release, "source_bmu": profile.source_pin,
        "model_selection_uses_exact_qualified_release_digest": True, "outer_merge_custody_verified": True,
        "bundled_root": ROOT_ID, "public_key_sha256": BB_ROOT_PUBKEY_SHA256,
        "whole_container_and_component_signatures_verified": False, "selected_inner_bmu": selected,
        "selected_inner_bmu_and_component_signatures_verified": True, "verified_inner_component_names": list(BMU_ROLES),
        "held_release_board_selector": profile.selector,
        "files": {name: _pin(body) for name, body in sorted(members.items())},
        "stock_kernel": kernel.to_evidence(), "proof_scope": "authenticated ordinary stock boot inputs",
        "boot_or_install_authority": False, "physical_controller_identity_verified": False,
        "device_contact": "none", "network_contact": "none",
    }
    if profile.nopic_variant:
        receipt["nopic_variant_evidence"] = _nopic_evidence(raw, header, profile.nopic_variant)
    if topology := STOCK_TOPOLOGIES.get(profile.target):
        receipt["stock_hashboard_topology"] = _stock_topology(raw, header, topology)
    return receipt, members


def _signed_minerfs_topology(raw, header, minerfs_sha256, topology_sha256):
    part = next(part for part in header.files if part.name == "minerfs.image.gz")
    image = raw[part.data_offset:part.data_offset + part.size]
    ordinary._need(_pin(image)["sha256"] == minerfs_sha256, "Exact signed BBCtrl miner filesystem required")
    ramdisk = parse_uboot_legacy_image(image)
    archive = cpio_entries(gunzip(ramdisk.payload, 32 * 1024**2))
    mode, body = archive["etc/topol.conf"]
    ordinary._need(stat.S_ISREG(mode[1]) and _pin(body)["sha256"] == topology_sha256,
                   "Exact BBCtrl topology inside the signed miner filesystem required")
    return json.loads(body)["config"]


def _stock_topology(raw, header, topology):
    rows = _signed_minerfs_topology(raw, header, topology.minerfs_sha256, _BHB42_2022_TOPOLOGY)
    selected = [row for row in rows if row["machine"] in topology.selectors]
    ordinary._need(sorted(row["machine"] for row in selected) == list(topology.selectors),
                   "Exact stock hashboard selectors required in the signed BBCtrl topology")
    return {
        "source_component": "minerfs.image.gz",
        "source_component_sha256": topology.minerfs_sha256,
        "topology_path": "/etc/topol.conf",
        "topology_sha256": _BHB42_2022_TOPOLOGY,
        "stock_hashboard_selectors": list(topology.selectors),
        "stock_geometry": {
            row["machine"]: {
                "asic": row["asic"]["asic_id"],
                "chips_per_chain": row["chain"]["chain_asic_num"],
                "declared_slots": row["chain"]["chain_num"],
                "address_interval": row["asic"]["asic_addr_interval"],
                "domains_per_chain": row["chain"]["chain_domain_num"],
                "pic_type": row["chain"]["pic"]["type"],
                "processor_literal": row["processor"]["type"],
                "stock_psu_family": row["power"]["type"],
                "stock_psu_versions": row["power"]["version"],
            }
            for row in selected
        },
        "physical_controller_binding_verified": False,
    }


def _nopic_evidence(raw, header, witness):
    topology = _signed_minerfs_topology(raw, header, witness.minerfs_sha256, witness.topology_sha256)
    rows = [row for row in topology if row["machine"] in witness.hashboard_ids]
    ordinary._need(sorted(row["machine"] for row in rows) == list(witness.hashboard_ids),
                   "Exact NoPIC hashboard selectors required in the BBCtrl stock topology")
    return {
        "published_original_psu": witness.original_psu_from_publisher,
        "stock_minerfs_sha256": witness.minerfs_sha256,
        "stock_topology_sha256": witness.topology_sha256,
        "stock_hashboard_rows": {
            row["machine"]: {
                "asic": row["asic"]["asic_id"],
                "asics_per_chain": row["chain"]["chain_asic_num"],
                "address_interval": row["asic"]["asic_addr_interval"],
                "declared_chain_slots": row["chain"]["chain_num"],
                "domains_per_chain": row["chain"]["chain_domain_num"],
                "table_processor": row["processor"]["type"],
                "table_pic": row["chain"]["pic"]["type"],
            }
            for row in rows
        },
    }


def process_stock_boot_inputs(target, source, action, directory=None):
    """Use the normal anchored export/resume workflow for a BBCtrl stock merge."""
    profile = PROFILES.get(target)
    ordinary._need(profile is not None, "Choose an exact supported BBCtrl stock merge target")
    return _produce(source, directory, action, profiles=(profile,), authenticate=_authenticate)
