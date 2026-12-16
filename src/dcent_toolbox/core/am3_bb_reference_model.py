# SPDX-License-Identifier: GPL-3.0-only
"""Compose and verify exact BBCtrl volatile models using the upstream reference DTB."""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dcent_toolbox.core import am3_bb_modern_boot as linux
from dcent_toolbox.core import am3_bb_volatile_model as media
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.classic_aml_candidate import cpio_entries, gunzip
from dcent_toolbox.core.native_sd_image import read_direct_snapshot
from dcent_toolbox.core.uboot_legacy_image import parse_uboot_legacy_image


EVIDENCE_PIN = "0af3024fb12e4d2b2f5489116c9c3964628771a8d4c8b2917590e335f816c17e"
REFERENCE_DTB_PIN = "3bb3b54e3a637d00a78e29eb6914b085d33180ffe254382a2d8547ab37a220d5"
LINUX_SOURCE_PIN = "142f9aed1c9f2e409dd72c5c490ad824dddf31f955ed2097d5989c4b5074fc28"
ENVIRONMENT = b"uenvcmd=echo DCENT signed CPU model only. Automatic boot disabled.\n"


@dataclass(frozen=True)
class Profile:
    target: str
    model: str
    hashboard: str
    label: bytes
    ramdisk_name: bytes
    init_sha256: str
    asics_per_chain: int
    asic: str = "BM1366"
    psu: str = "APW12"
    require_braiins_selector: bool = True
    require_epic_beagleboard: bool = False
    evidence_sha256: str | None = None
    evidence_filename: str = "BBB-BINARY-AND-STOCK-CUSTODY.json"
    address_interval: int = 2

    @property
    def schema(self) -> str:
        return f"dcentos.{self.target}-{self.hashboard.lower()}-volatile-cpu-model/v1"

    @property
    def topology(self) -> dict:
        return {"asic": self.asic, "chains": 3, "asics_per_chain": self.asics_per_chain,
                "address_interval": self.address_interval, "psu": self.psu}

    def marker(self) -> bytes:
        keys = ("asic", "chains", "asics_per_chain", "address_interval")
        topology = self.topology
        fields = [self.target, self.hashboard, *(str(topology[key]) for key in keys)]
        return ("\n".join(fields) + "\n").encode("ascii")


S19K_PRO = Profile(
    "am3-bb-s19kpro", "Antminer S19k Pro", "BHB56902", b"BBCS19KPRO ", b"DCENT S19k Pro BBCtrl model",
    "627642434603b7a4cd155c54473525aaa16c82f2a1a41d2971d399e88f184da0", 77,
)
S19K_PRO_DASH = Profile(
    S19K_PRO.target, S19K_PRO.model, "BHB56902-", b"BBC56902D  ", b"DCENT S19k Pro BHB56902- model",
    "5afe9cbee15d9e9498a0f7b17699c8b1ff06119241f135f909b3564ca2449608", 77,
    evidence_sha256="e05b7d8e70220d93702c0945e226f3b008ae394b2616321e3e3a50f24389bfff",
    evidence_filename="BHB56902-DASH-PROFILE-EVIDENCE.json",
)
S19K_PRO_PROFILES = (
    S19K_PRO,
    Profile(S19K_PRO.target, S19K_PRO.model, "BHB56903", b"BBC56903   ", b"DCENT S19k Pro BHB56903 model",
            "3d596230ff26c8ac801ecc7133d147aadb9c7f5bc347ed70cfc150f1018228b3", 77,
            require_epic_beagleboard=True),
    Profile(S19K_PRO.target, S19K_PRO.model, "BHB56907", b"BBC56907   ", b"DCENT S19k Pro BHB56907 model",
            "b18d7f2913f3a24341bebad2e99cb71a5430901a428c6293594f89b9a838faa2", 77,
            require_epic_beagleboard=True),
    S19K_PRO_DASH,
)
S19_CLASSIC = Profile(
    "am3-bb-s19-classic", "Antminer S19", "NBS1902", b"BBCNBS1902 ", b"DCENT S19 NBS1902 BBCtrl model",
    "7b302a2c011c43a0ba571b65233ac02c4322a4e2ee45f3a9bf31dce463ee141d", 76,
    asic="BM1398P", psu="APW121215a/b/c", require_braiins_selector=False, address_interval=3,
    evidence_sha256="ac3ee9840714f3ed265fcc9083a96826ba24522e61337f7bc944eda0ba87bdf0",
    evidence_filename="S19-CLASSIC-BB-PROFILE-EVIDENCE.json",
)
S19_XP_TARGET = "am3-bb-s19xp"
S19_XP = (
    Profile(S19_XP_TARGET, "Antminer S19 XP", "BHB56801", b"BBCXP56801 ", b"DCENT S19 XP BHB56801 model",
            "d629fe51dbe24e31e9e84cc2e60fb62c417271f510def3193652d7f0680bfd53", 110),
    Profile(S19_XP_TARGET, "Antminer S19 XP", "BHB56802", b"BBCXP56802 ", b"DCENT S19 XP BHB56802 model",
            "d56748ba519dcbd8e0bbefcdca19d705ff16f7682139c1e1e1a7f340773797e2", 110),
)
S19_XP_PLUS = Profile(
    "am3-bb-s19xpplus", "Antminer S19 XP+", "BHB68707", b"BBCXP68707 ", b"DCENT S19 XP+ BHB68707 model",
    "b50cec0a33c983b7065730e004d0eb2a2149aa69ea36b6f63187e9f9a0585090", 108,
    asic="BM1368", psu="APW11A", require_braiins_selector=False, require_epic_beagleboard=True,
)
S19J_XP = Profile(
    "am3-bb-s19jxp", "Antminer S19j XP", "BHB56804", b"BBCXP56804 ", b"DCENT S19j XP BHB56804 model",
    "1c02498c24e171696108f510013dbcbefcf8013f657f99dee514aefe4df80876", 110,
    psu="APW17", require_epic_beagleboard=True,
    evidence_sha256="150b092bde36afc5af08199d36a0f2d0277e2d4446dc300f4befc333b0c10a3d",
    evidence_filename="BHB56804-PROFILE-EVIDENCE.json",
)
S19J_XP_DASH = Profile(
    S19J_XP.target, S19J_XP.model, "BHB56804-", b"BBCXP56804D", b"DCENT S19j XP BHB56804- model",
    "f821bbce82d480f190503cd68cdde1bfb6a54045409a2229c15e3b6679a00e99", 110,
    psu="APW17", require_epic_beagleboard=True,
    evidence_sha256="1fcdfcd31f5aa864381ef4b0a406e7379987792189f46fbc93160487d9b88921",
    evidence_filename="BHB56804-DASH-PROFILE-EVIDENCE.json",
)
S19J_PRO_NOPIC_TARGET = "am3-bb-s19jpro-nopic"
S19J_PRO_PLUS_NOPIC_TARGET = "am3-bb-s19jpro-plus-nopic"
NOPIC_TARGETS = (S19J_PRO_NOPIC_TARGET, S19J_PRO_PLUS_NOPIC_TARGET)
NOPIC_EVIDENCE_PIN = "cb13746ae49e773a40247ac70266b53f70a525dc25a88d5e78e4d002e716bca0"
NOPIC_EVIDENCE_FILENAME = "BBB-S19J-NOPIC-PROFILE-EVIDENCE.json"


def _nopic_profile(target: str, model: str, code: str, init_sha256: str, chips: int) -> Profile:
    return Profile(target, model, f"BHB{code}", f"BBCNP{code} ".encode("ascii"),
                   f"DCENT BHB{code} BBCtrl NoPIC".encode("ascii"), init_sha256, chips,
                   asic="BM1362", psu="APW121215d/e/f/g",
                   evidence_sha256=NOPIC_EVIDENCE_PIN, evidence_filename=NOPIC_EVIDENCE_FILENAME)


S19J_PRO_NOPIC = (
    _nopic_profile(S19J_PRO_NOPIC_TARGET, "Antminer S19j Pro NoPIC", "42603",
                   "5d1b75fe702a0bdae94a03b936ed80d91ad08dd255bb71d59d78f19fbd5303fb", 126),
    _nopic_profile(S19J_PRO_NOPIC_TARGET, "Antminer S19j Pro NoPIC", "42631",
                   "e779bf07a2159240b3485e05f5f68950039124cd530237271cc4adb078940738", 126),
    _nopic_profile(S19J_PRO_NOPIC_TARGET, "Antminer S19j Pro NoPIC", "42651",
                   "18286ba2ed6d1b7fa81042fb617c473cc780abb66ee401144d2a017c6487089a", 126),
)
S19J_PRO_PLUS_NOPIC = _nopic_profile(
    S19J_PRO_PLUS_NOPIC_TARGET, "Antminer S19j Pro Plus NoPIC", "42612",
    "8dd105eb0b7b4ac1f401aafeef9844ea14a2ebe8adf543e89221f5356820a61a", 120,
)
PROFILES = {S19K_PRO.target: S19K_PRO_PROFILES, S19_CLASSIC.target: (S19_CLASSIC,), S19_XP_TARGET: S19_XP,
            S19_XP_PLUS.target: (S19_XP_PLUS,), S19J_XP.target: (S19J_XP, S19J_XP_DASH),
            S19J_PRO_NOPIC_TARGET: S19J_PRO_NOPIC, S19J_PRO_PLUS_NOPIC_TARGET: (S19J_PRO_PLUS_NOPIC,)}
_DASHED_SELECTOR_GROUPS = {
    (S19J_XP.target, S19J_XP_DASH.hashboard): (S19J_XP, "S19j XP", ("BHB56804", "BHB56804-")),
    (S19K_PRO.target, S19K_PRO_DASH.hashboard): (
        S19K_PRO, "S19k Pro NoPIC", ("BHB56902", "BHB56902-", "BHB56903", "BHB56907"),
    ),
}


def select_profile(target: str, hashboard: str | None) -> Profile:
    variants = PROFILES.get(target)
    if variants is None:
        raise ValueError(f"Unknown BBCtrl reference model target {target}")
    if hashboard is None:
        if target == S19K_PRO.target:
            return S19K_PRO
        if target == S19J_XP.target:
            return S19J_XP
        if len(variants) == 1:
            return variants[0]
        raise ValueError(f"Choose an explicit --hashboard for {target}")
    for profile in variants:
        if profile.hashboard == hashboard:
            return profile
    raise ValueError(f"Hashboard {hashboard} does not belong to the {target} model")


def profile_evidence(raw: bytes, profile: Profile) -> dict:
    pin = media.pin(raw)
    if pin["sha256"] != (profile.evidence_sha256 or EVIDENCE_PIN):
        raise ValueError(f"Exact independently observed {profile.model} compatibility evidence required")
    evidence = json.loads(raw)
    if profile.target in NOPIC_TARGETS:
        return _nopic_profile_evidence(evidence, profile, pin)
    if profile.target == S19_CLASSIC.target:
        return _classic_profile_evidence(evidence, profile, pin)
    if group := _DASHED_SELECTOR_GROUPS.get((profile.target, profile.hashboard)):
        return _dashed_profile_evidence(evidence, profile, pin, *group)
    hashboard = profile.hashboard
    epic = evidence["epic"]
    shipped = epic["hashboard_rows"][hashboard]
    topology = {
        "asic": shipped["asic_id"], "chains": shipped["chain_num"],
        "asics_per_chain": shipped["chain_asic_num"],
        "address_interval": shipped["asic_address_interval"], "psu": shipped["psu_type"],
    }
    if topology != profile.topology or not evidence["luxos"]["hashboard_byte_offsets"][hashboard]:
        raise ValueError(f"{profile.model} {hashboard} topology or independent publisher observations differ")
    report = {"observation": pin, "topology": topology, "hashboard": hashboard,
              "scope": "compiled model descriptor and corroborating compatible-carrier publications"}
    if profile.require_braiins_selector:
        if not evidence["braiins"]["model_and_platform_byte_offsets"][hashboard]:
            raise ValueError(f"Exact Braiins selector evidence required for {profile.model} {hashboard}")
    if profile.require_epic_beagleboard:
        if (epic["hardware_compatibility"] != ["antminer-beagleboard-umcos-bms-nand-r1"]
                or "ti,am335x-bone" not in epic["embedded_dtb"]["compatible"]
                or epic["byte_identical_to_current_xilinx_table"] is not True):
            raise ValueError(f"Exact ePIC BeagleBoard package and matching Xilinx model table required for {hashboard}")
        report["sources"] = {"epic_beagleboard_archive_sha256": epic["archive_sha256"],
                             "epic_shared_model_table_sha256": epic["table_sha256"],
                             "luxos_miner_sha256": evidence["luxos"]["sha256"]}
    if profile.target == S19J_XP.target:
        report["scope"] = evidence["scope"]
        report["sources"].update(braiins_exact_compatibility_publication=evidence["exact_braiins_public_card"],
                                 braiins_beaglebone_image_sha256=evidence["braiins"]["image_sha256"])
        report["epic_carrier_provenance"] = "generic-am335x-and-shared-model-table"
        report["exact_oem_bbctrl_artifact_found"] = evidence["exact_oem_bbctrl_artifact_found"]
    return report


def _dashed_profile_evidence(evidence: dict, profile: Profile, observation: dict, base_profile: Profile,
                             publisher_model: str, group_keys: tuple[str, ...]) -> dict:
    group, pair = evidence["braiins_group"], evidence["vnish_pair"]
    selectors = [(item["key"], item["explicit_byte_length"]) for item in group["selectors"]]
    if (group["model"] != publisher_model or selectors != [(key, len(key)) for key in group_keys]
            or pair["plain"] != base_profile.hashboard or pair["dashed"] != profile.hashboard
            or pair["chips_per_chain"] != profile.asics_per_chain
            or pair["descriptor_fields_that_differ"] != ["btm_model"]):
        raise ValueError(f"The exact published dashed selector evidence differs for {profile.hashboard}")
    base = profile_evidence(evidence["base_profile_evidence"].encode(), base_profile)
    return {**base, "observation": observation, "hashboard": profile.hashboard,
            "topology_reference_hashboard": base_profile.hashboard, "scope": evidence["scope"],
            "sources": {**base.get("sources", {}), "braiins_selector_elf_sha256": evidence["braiins_elf_sha256"],
                        "selector_group_receipt_sha256": evidence["selector_group_receipt_sha256"],
                        "vnish_descriptor_sha256": evidence["vnish_descriptor_sha256"]}}


def _classic_profile_evidence(evidence: dict, profile: Profile, observation: dict) -> dict:
    publisher, stock, product = evidence["publisher"], evidence["bbctrl"], evidence["product_topology"]
    if (publisher["model"] != profile.model or publisher["carrier"] != "BeagleBone"
            or publisher["hashboard_count"] != profile.topology["chains"]
            or publisher["original_psu"] != profile.psu or publisher["chips_per_chain"] != profile.asics_per_chain
            or stock["variant"] != "BBCtrl_BHB42XXX" or stock["root"] != "bitmain-bbctrl-20210622"
            or stock["topology_contains_nbs1902"] is not False or product["signed_stock_controller"] != "zynq"
            or product["hashboard"] != profile.hashboard or product["asic"] != profile.asic
            or product["chips_per_chain"] != profile.asics_per_chain
            or product["address_interval"] != profile.address_interval):
        raise ValueError("Exact classic S19 BBCtrl stock input and NBS1902 product lineage required")
    return {
        "observation": observation, "hashboard": profile.hashboard, "topology": profile.topology,
        "scope": evidence["scope"], "rooted_bbctrl_stock_input": stock,
        "signed_zynq_product_topology": product, "publisher": publisher,
    }


def _nopic_profile_evidence(evidence: dict, profile: Profile, observation: dict) -> dict:
    board = profile.hashboard
    publisher = evidence["publisher"]
    publication = publisher["models"][profile.model]
    if (publisher["carrier"] != "BeagleBone" or publisher["no_pic"] is not True
            or tuple(publication["hashboards"]) != tuple(row.hashboard for row in PROFILES[profile.target])
            or publisher["original_psu"] != profile.psu or publisher["hashboard_count"] != 3
            or publication["asics_per_chain"] != profile.asics_per_chain):
        raise ValueError(f"Published BeagleBone NoPIC selection differs for {board}")

    epic, braiins = evidence["epic"], evidence["braiins"]
    shipped = epic["hashboard_rows"][board]
    stock = evidence["stock"][profile.model]
    row = stock["hashboard_rows"][board]
    bbctrl_stock = profile.target == S19J_PRO_NOPIC_TARGET
    stock_variant = "BBCtrl_BHB42XXX" if bbctrl_stock else "zynq7007_BHB42XXX"
    roles = stock["authenticated_bbctrl_boot_roles"]
    if (not braiins["model_and_platform_byte_offsets"][board] or "ti,am335x-bone" not in braiins["dtb"]["compatible"]
            or "ti,am335x-bone" not in epic["embedded_dtb"]["compatible"]
            or epic["hardware_compatibility"] != ["antminer-beagleboard-umcos-bms-nand-r1"]
            or epic["byte_identical_to_current_xilinx_table"] is not True
            or shipped["asic_id"] != row["asic"] or row["asic"] != profile.asic
            or shipped["chain_asic_num"] != row["asics_per_chain"] or row["asics_per_chain"] != profile.asics_per_chain
            or shipped["asic_address_interval"] != row["address_interval"] or row["address_interval"] != 2
            or shipped["chain_num"] != row["declared_chain_slots"] or row["declared_chain_slots"] != 4
            or row["domains_per_chain"] != publication["domains_per_chain"]
            or stock["selected_member"]["variant"] != stock_variant
            or set(roles) != ({"BOOT.bin", "devicetree.dtb", "uImage"} if bbctrl_stock else set())):
        raise ValueError(f"Independent carrier or signed NoPIC topology differs for {board}")

    return {
        "observation": observation, "hashboard": board, "topology": profile.topology,
        "scope": evidence["scope"], "expected_domains_per_chain": publication["domains_per_chain"],
        "signed_shared_stock_topology": row, "signed_stock_topology_subtype": stock_variant,
        "authenticated_oem_bbctrl_stock_boot_roles": roles,
        "epic_carrier_provenance": "generic-am335x-and-shared-model-table",
        "sources": {
            "braiins_exact_compatibility_publication": publisher["url"],
            "braiins_beaglebone_image_sha256": braiins["image_sha256"],
            "epic_beagleboard_archive_sha256": epic["archive_sha256"],
            "epic_shared_model_table_sha256": epic["table_sha256"],
            "signed_stock_topology_sha256": stock["signed_topology_sha256"],
        },
    }


def manifest(files: dict, evidence: dict, profile: Profile) -> dict:
    return {
        "schema": profile.schema, "board_target": profile.target, "model_only": True,
        "profile_evidence": evidence, "reference_dtb": "Linux 5.4.242 am335x-boneblack.dts",
        "linux_source_sha256": LINUX_SOURCE_PIN, "load_profile": linux.LOAD_PROFILE,
        "physical_boot_verified": False, "oem_bbc_stock_inputs_authenticated": False,
        "boot_or_install_authority": False, "automatic_boot": False,
        "files": {name: media.pin(body) for name, body in files.items() if name not in (media.MANIFEST, media.SIGNATURE)},
    }


def verify_payloads(files: dict[str, bytes], profile: Profile) -> dict:
    if (media.pin(files[media.KERNEL])["sha256"] != linux.RECOVERY_KERNEL_SHA256
            or media.pin(files[media.DTB])["sha256"] != REFERENCE_DTB_PIN
            or files["uEnv.txt"] != ENVIRONMENT):
        raise ValueError("Exact GPL kernel, upstream BeagleBone reference DTB and idle environment required")
    ramdisk = parse_uboot_legacy_image(files[media.RAMDISK])
    archive = gunzip(ramdisk.payload, media.MIB)
    _, init = cpio_entries(archive).get("init", (None, b""))
    if files[media.RAMDISK] != media.pack_ramdisk(init, profile):
        raise ValueError("BBCtrl model initramfs profile, contents or legacy wrapper differs")
    return linux.kernel_envelope(files[media.KERNEL])


def _verify_card_files(files, trust, evidence, profile: Profile):
    try:
        trust.verify(files[media.SIGNATURE], files[media.MANIFEST])
    except InvalidSignature as error:
        raise ValueError("Model signature rejected by the selected public key") from error
    resolved = manifest(files, evidence, profile)
    if files[media.MANIFEST] != media.manifest_bytes(resolved):
        raise ValueError("Signed descriptor differs from the exact BBCtrl model and media roles")
    return resolved, verify_payloads(files, profile)


def verify_open_card(candidate, trust, scratch, evidence, expected_image_sha256, profile: Profile):
    if expected_image_sha256 is not None and candidate.sha != expected_image_sha256:
        raise ValueError("BBCtrl model image differs from its independent SHA-256 pin")
    return _verify_card_files(media.extract_image(candidate, scratch, profile), trust, evidence, profile)


def _check_stock_lineage(raw: bytes, profile: Profile, receipt: dict) -> None:
    if profile.target != S19J_PRO_NOPIC_TARGET:
        raise ValueError("Joined stock review requires the standard S19j Pro NoPIC BBCtrl model")
    expected = json.loads(raw)["stock"][profile.model]
    topology = receipt.get("nopic_variant_evidence") or {}
    if (receipt.get("board_target") != profile.target
            or receipt.get("stock_control_family") != "BBCtrl"
            or receipt.get("outer_merge_custody_verified") is not True
            or receipt.get("selected_inner_bmu_and_component_signatures_verified") is not True
            or receipt.get("source_bmu") != expected["outer"]
            or receipt.get("selected_inner_bmu") != expected["selected_member"]
            or receipt.get("stock_subtype") != expected["selected_member"]["variant"]
            or receipt.get("bundled_root") != expected["bundled_root"]
            or topology.get("stock_minerfs_sha256") != expected["signed_minerfs_sha256"]
            or topology.get("stock_topology_sha256") != expected["signed_topology_sha256"]
            or topology.get("stock_hashboard_rows", {}).get(profile.hashboard) != expected["hashboard_rows"][profile.hashboard]
            or any(receipt.get("files", {}).get(role) != pin
                   for role, pin in expected["authenticated_bbctrl_boot_roles"].items())):
        raise ValueError("Authenticated BBCtrl stock member, roles or hashboard topology differ from the signed model evidence")


def _verify_portable_reference(profile, image, trusted_key, expected_image_sha256, evidence, *, output):
    def verify(staged, trust):
        return _verify_card_files(media.read_portable_card(staged, profile), trust, evidence, profile)

    return media.verify_model_on_host(image, trusted_key, expected_image_sha256, verify,
                                      output=output, label="BBCtrl reference model")


def verify_local_model(profile: Profile, image: Path, profile_observation: Path, trusted_key: Path,
                       expected_image_sha256: str, *, output: Path | None = None,
                       stock_receipt: dict | None = None) -> dict:
    """Verify and optionally prepare the selected ordinary-file BBCtrl CPU model."""
    def resolve_evidence(raw):
        evidence = profile_evidence(raw, profile)
        if stock_receipt is not None:
            _check_stock_lineage(raw, profile, stock_receipt)
        return evidence

    if not ordinary._backend_available():
        raw = read_direct_snapshot(Path(profile_observation), 64 * 1024, label="BBCtrl reference evidence")
        return _verify_portable_reference(profile, image, trusted_key, expected_image_sha256,
                                          resolve_evidence(raw), output=output)

    def verify(candidate, trust, scratch, resources):
        evidence = resolve_evidence(media.read_file(profile_observation, 64 * 1024, resources))
        return verify_open_card(candidate, trust, scratch, evidence, expected_image_sha256, profile)

    report = media.verify_portable_model(image, trusted_key, expected_image_sha256, verify, output=output)
    if output is not None:
        report["full_output_readback"] = True
    return report


def process(args: argparse.Namespace, profile: Profile) -> dict:
    ordinary._require_backend()
    image = ordinary._canonical(args.image)
    compose = args.action == "compose"
    image_pin = None if compose else args.expected_image_sha256
    if image.suffix != ".img" or (compose and image.exists()):
        raise ValueError("Choose a direct ordinary .img path with a fresh name for composition")
    if image_pin is not None and not re.fullmatch(r"[a-f0-9]{64}", image_pin):
        raise ValueError("Choose an independent lowercase SHA-256 image digest")

    with ordinary._resources() as resources:
        parent = ordinary._Directory(image.parent)
        resources.append(parent)
        parent_info = os.fstat(parent.fd)
        if compose and (parent_info.st_uid != os.geteuid() or parent_info.st_mode & 0o022):
            raise ValueError("Choose an owned output parent without group or world write permission")
        evidence = profile_evidence(media.read_file(args.profile_evidence, 64 * 1024, resources), profile)
        with tempfile.TemporaryDirectory(prefix=".dcent-bb-reference-model-", dir=parent.path if compose else None) as work:
            scratch = Path(work)
            if compose:
                key = serialization.load_pem_private_key(media.read_file(args.signing_key, 4096, resources), password=None)
                if not isinstance(key, Ed25519PrivateKey):
                    raise ValueError("Ed25519 model signing key required")
                trust = key.public_key()
                files = {"uEnv.txt": ENVIRONMENT,
                         media.KERNEL: media.read_file(args.kernel, media.LIMITS[media.KERNEL], resources),
                         media.DTB: media.read_file(args.dtb, media.LIMITS[media.DTB], resources),
                         media.RAMDISK: media.pack_ramdisk(media.read_file(args.init, media.MIB, resources), profile)}
                verify_payloads(files, profile)
                files[media.MANIFEST] = media.manifest_bytes(manifest(files, evidence, profile))
                files[media.SIGNATURE] = key.sign(files[media.MANIFEST])
                staged = media.compose_image(files, scratch, profile)
                directory = ordinary._Directory(scratch, parent=parent)
                resources.append(directory)
                candidate = ordinary._File(directory, staged.name, media.IMAGE_BYTES)
            else:
                trust = serialization.load_pem_public_key(media.read_file(args.public_key, 4096, resources))
                if not isinstance(trust, Ed25519PublicKey):
                    raise ValueError("Independent Ed25519 model public key required")
                candidate = ordinary._File(parent, image.name, media.IMAGE_BYTES)
            resources.append(candidate)
            resolved, envelope = verify_open_card(candidate, trust, scratch, evidence, image_pin, profile)
            if compose:
                media.publish_card(candidate, parent, image.name, resources)
            return media.card_report(candidate.sha, trust, resolved, envelope, image, args.action)
