# SPDX-License-Identifier: GPL-3.0-only
"""Verify and prepare signed, read-only Cvitek development SD bundles."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import struct
from tempfile import TemporaryDirectory

from . import cv1835_stock_boot_inputs as cv
from . import s19kpro_dashed_reference as s19k_reference
from . import s23e_model_layout as layout
from .cv1835_model_lineage import LINEAGE, S19J_XP_DASHED_TAG, S19J_XP_DASHED_TARGET, U3_MODEL_KERNEL, U3_TARGET
from .fit_configuration_signature import verify_fit_configuration_signature
from .flattened_device_tree import FdtLimits, parse_fdt
from .s23e_model_media import _open
from .t21_hashboard_reference import CVITEK_TARGET as T21_REFERENCE_TARGET
from .zynq_stock_boot_inputs import StockBootProfile, U3S21EXPH


IMAGE_NAME = "cv1835-sdboot-media.img"
CARD_BYTES = 17 * 1024**2
ROLE_LIMITS = {
    IMAGE_NAME: 19 * 1024**2,
    layout.LOADER_NAME: 1527176,
    layout.CONTROL_NAME: 1024**2 + 8192,
    layout.PUBLIC_KEY_NAME: 4096,
    "BOOTARGS.txt": 1024,
}
LOADER_PIN = {"bytes": ROLE_LIMITS[layout.LOADER_NAME],
              "sha256": "99a9791824fb236d03dc116da73b794832d5516e731f292f4338503d3d2e7cb6"}
FIT_MEMBERS = {"kernel": "linux", "ramdisk": "root", "fdt": "board"}
ordinary = layout.ordinary
need = layout.need


@dataclass(frozen=True)
class CvitekMediaProfile:
    stock: StockBootProfile
    tag: str
    linux: tuple[int, str]
    root: tuple[int, str]
    board: tuple[int, str]
    card_bytes: int = CARD_BYTES
    variant_target: str | None = None
    legacy_root: tuple[int, str] | None = None

    @property
    def target(self):
        return self.variant_target or (U3_TARGET if self.stock is U3S21EXPH else self.stock.target)

    @property
    def pins(self):
        return {role: {"bytes": size, "sha256": digest}
                for role, (size, digest) in (("linux", self.linux), ("root", self.root), ("board", self.board))}


NOPIC_PROFILES = {profile.target: profile for profile in (
    CvitekMediaProfile(cv.S19J_PRO_NOPIC, "s19j-pro-nopic-cv1835",
                       (4586067, "12be28047133c3a391d341390a6597334d851d8e14e0598b2627537f33989599"),
                       (10168563, "7f86bd421b35cc928c85536e2f7d90c5c540a6ce45d8477bfdf467454a0c1cdb"),
                       (7451, "066d8d7692ecacb58aa1a2210a5f2f9de2289ff3168b0e5495f7e08e2384a2f3")),
    CvitekMediaProfile(cv.S19J_PRO_PLUS_NOPIC, "s19j-pro-plus-nopic-cv1835",
                       (4586063, "98b6ae9aa15e3cffd2aa39587f3f9e853a4e1a1bda1446a28f66016d28a8a0be"),
                       (10168588, "5ff5aa19d32cffc6ad9272b1ea99af28718c13a135838ff707a5b3062b1ffc31"),
                       (7455, "3fb922f5d6261cc2cbe674e3a977ac82753f8704996df3e536587cb1bd96a559")),
    CvitekMediaProfile(cv.S19K_PRO_NOPIC, "s19k-pro-nopic-cv1835",
                       (4586599, "db78ba4701b5ca946cbaa39bbd60a975c6edd6ee1ed2f31b4461fae8f379556a"),
                       (10168565, "9abbdbd013e24756bb91770cc0c830545577b1a4f68e1a3610af638c6607caf6"),
                       (7451, "c6a8ce595b332eb1903a83b6ebe392bf398ff2f72245c8cd16e25f469c1e06dd")),
    CvitekMediaProfile(cv.S19K_PRO_NOPIC, s19k_reference.CVITEK_TAG,
                       (4586599, "db78ba4701b5ca946cbaa39bbd60a975c6edd6ee1ed2f31b4461fae8f379556a"),
                       (10168565, "a166121017a1ecfe75ba3d280d110f8e644142b577e85d220d4b1474ba01f5f4"),
                       (7463, "f450f24888de7084b62131984f8bcf3984e0750df65f53fad5437326a80dfd1b"),
                       variant_target=s19k_reference.CVITEK_TARGET),
)}
STANDARD_PROFILES = {profile.target: profile for profile in (
    CvitekMediaProfile(cv.S19J_XP, S19J_XP_DASHED_TAG,
                       (4586481, "031d02727d38ce9438afbf0c6a77b9d2c78d8fd68a3e3ea9bd9cc79b1490d968"),
                       (10168576, "eace43393c0bf72c892d1061e23c1f6607192d1edd9816e334e98b77552e3daf"),
                       (7455, "01f5b5143947fe1cdbc4e8f09a1c8aaa8fa01e0c99cbe183fdc0a56c86573afd"),
                       variant_target=S19J_XP_DASHED_TARGET),
    CvitekMediaProfile(cv.S21_PLUS_HYDRO, "s21-plus-hydro-cv1835",
                       (4585583, "7b7414149a3fcb9ed622c568804cc02d7fa99e6170c0df8ba585e72cb6498937"),
                       (10168584, "3ea359461409cd301c3724a650f65f0af359d098c9af124aeb318ade51f3cad1"),
                       (7451, "12115cacdc50d649cc141af755fbea3952a89f002141db16c1f1bbf82607cadb"),
                       legacy_root=(10200329, "2206e1a5febff1dd177958da37836e4325a96129db8e10f8bfe471ea47854628")),
    CvitekMediaProfile(cv.S19_PRO, "s19-pro-cv1835",
                       (4586067, "12be28047133c3a391d341390a6597334d851d8e14e0598b2627537f33989599"),
                       (10168554, "0a9ed32d99c1099728d34e38df5080cd9c43f08c04b17ef7843977ae019e37bd"),
                       (7443, "01c005b972e6fc1e8c74f9661b16545e123938b316594f423d7ff77cacdf7902")),
    CvitekMediaProfile(cv.T21, "t21-cv1835",
                       (4585661, "7473313f148f680dd16cf61a277e8606841c2d67470279a10e723dd47ffbf41c"),
                       (10168560, "6b1886cc93569fe73e542d6c33f56a84d708c37d0b99423e05988e2cdf0d9e3f"),
                       (7406, "b5ff901469d6f03601933c0a26c63b3f6b52c7e41e7b535b56b1ed85f0ddd44e")),
    CvitekMediaProfile(cv.T21, "t21-cv1835-bhb68701-dash",
                       (4585661, "7473313f148f680dd16cf61a277e8606841c2d67470279a10e723dd47ffbf41c"),
                       (10168510, "57c5814b659208da13f818c033a5150fe15ce487c04e7e7e57e975b2841d1f1f"),
                       (7418, "c756fa63c51a7f56393c32134c9d8d8c33842c5cae6021818ea54afeb62e14d6"),
                       variant_target=T21_REFERENCE_TARGET),
    CvitekMediaProfile(U3S21EXPH, "u3s21exph-cv1835", (U3_MODEL_KERNEL["bytes"], U3_MODEL_KERNEL["sha256"]),
                       (10168573, "64565e3ad4bf6346d9edc760cb4c58178f1c0f3024bdf18be7a3f152e6662daa"),
                       (7443, "114336479aed663d866491e46ae0ef0e7da6158e60cb41987d97eb5e56ca6bb5"), 19 * 1024**2),
)}
PROFILES = {**NOPIC_PROFILES, **STANDARD_PROFILES}
_STOCK_FIT_PINS = {
    cv.S19J_XP.target: {"bytes": 4666874, "sha256": "9e0ac57737e9658a061d4dee93102e626415f9a29809832f38dea51fe2868ff5"},
    cv.S21_PLUS_HYDRO.target: {"bytes": 4665974, "sha256": "3ffbd41f68bacd0437738cc6d52bab25d9f8c0aa5177f74c5106339705742342"},
    cv.S19_PRO.target: {"bytes": 4666458, "sha256": "488bf57bf00b1be742f01b1f076d75f05810f0cfef0d9ba1dd42d8c379a13f8e"},
    cv.T21.target: {"bytes": 4666054, "sha256": "0a4d7dc9905593f1835740b90be2be089847ec9b0cbf3f716b3f487dcf2f7996"},
}


def _check_stock_evidence(report, profile, *, legacy):
    stock = profile.stock
    if stock.merge is not None:
        inner = {**stock.merge.pin, "board_label": stock.merge.board_label,
                 "offset": stock.merge.inner_offset, "variant": stock.subtype}
        need(report.get("source_signed_inner_bmu") == inner and report.get("source_bundled_root") == cv.ROOT_ID,
             "Exact signed Cvitek inner member and bundled root required")
    else:
        need(profile.target == U3_TARGET and report.get("source_bundled_root") == "s21-hyd"
             and report.get("source_stock_uimage") == {
                 "bytes": 4057320, "sha256": "3d0cc32c50ad460a443383d18a1f1f68d0662a504132d9e71750c83249f4f81e",
             }, "Exact rooted U3S21EXPH Zynq stock lineage required")
    if profile.target in LINEAGE:
        need(legacy or report.get("product_stock_lineage") == LINEAGE[profile.target],
             "Exact model-specific stock lineage required")
        if expected_fit := _STOCK_FIT_PINS.get(stock.target):
            need(report.get("source_stock_fit") == expected_fit,
                 f"Exact {stock.label} Cvitek stock FIT witness required")
        return
    witness = cv.NOPIC_STOCK_INPUTS[stock][1]
    evidence = report.get("nopic_variant_evidence")
    need(type(evidence) is dict and evidence.get("stock_hashboard_selectors") == list(witness.hashboards)
         and type(evidence.get("topology_members")) is dict
         and {path: pin["sha256"] for path, pin in evidence["topology_members"].items()} == dict(witness.sources),
         "Exact signed Cvitek stock topology witness required")


def _check_receipt(report, profile):
    stock = profile.stock
    need(report.get("schema") == f"dcentos.{profile.tag}-{stock.release}-qemu-signed-sd/v1"
         and report.get("state") == f"signed_{profile.tag.replace('-', '_')}_qemu_sd_prepared"
         and report.get("board_target") == profile.target and report.get("source_bmu") == stock.source_pin
         and report.get("required_model_configuration") == profile.tag + "-qemu-idle"
         and report.get("fit_required_key_verified") is True
         and report.get("model_only") is True and report.get("read_only_media") is True
         and report.get("persistent_data") is False and report.get("permits_hardware_publication") is False
         and report.get("resident_loader_admission_verified") is False
         and report.get("device_contact") == report.get("network_contact") == "none",
         "Exact Cvitek development producer and stock identity required")
    legacy = profile.legacy_root is not None and "product_stock_lineage" not in report
    _check_stock_evidence(report, profile, legacy=legacy)
    if profile.target == s19k_reference.CVITEK_TARGET:
        need(report.get("model_reference") == s19k_reference.model_reference(stock.target)
             and report.get("source_stock_fit") == {
                 "bytes": 4666990, "sha256": "7253d4f3edcffffbf1b96d27dee6e6dcdcd8cc0e97ca1eb77bdac421b9425556",
             }, "Exact S19k Pro Cvitek model reference and stock FIT required")
    pins = profile.pins
    if legacy:
        size, digest = profile.legacy_root
        pins["root"] = {"bytes": size, "sha256": digest}
    need(report.get("fit_members") == pins, "Exact Cvitek model kernel and first-party FIT payloads required")
    files = report["files"]
    need(type(files) is dict and set(files) == set(ROLE_LIMITS), "Exact Cvitek model bundle required")
    for role, pin in files.items():
        need(type(pin) is dict and set(pin) == {"bytes", "sha256"} and type(pin["bytes"]) is int
             and 0 < pin["bytes"] <= ROLE_LIMITS[role] and re.fullmatch(r"[a-f0-9]{64}", pin["sha256"]),
             f"Invalid Cvitek NoPIC member pin for {role}")
    need(files[IMAGE_NAME]["bytes"] == profile.card_bytes and files[layout.LOADER_NAME] == LOADER_PIN,
         "Exact Cvitek model card capacity and upstream QEMU loader required")
    return files


def _read_card(work, profile, expected_fit):
    image = work / IMAGE_NAME
    with image.open("rb") as stream:
        header = stream.read(layout.BOOT_OFFSET)
    expected = bytearray(layout.BOOT_OFFSET)
    struct.pack_into("<B3sB3sII", expected, 446, 0, b"\xfe\xff\xff", 0x0E, b"\xfe\xff\xff", layout.BOOT_START,
                     (profile.card_bytes - layout.BOOT_OFFSET) // layout.SECTOR_BYTES)
    expected[510:512] = b"\x55\xaa"
    need(header == expected, "Exact single read-only Cvitek model FAT partition required")
    fat = str(image) + "@@" + str(layout.BOOT_OFFSET)
    need(set(layout._run(work, "mdir", "-i", fat, "-b", "::/").splitlines()) == {b"::/sdboot.itb", b"::/manifest.json"},
         "Exact Cvitek model FAT file roster required")
    fit = work / layout.FIT_NAME
    manifest = work / "manifest.json"
    for path in (fit, manifest):
        layout._run(work, "mcopy", "-i", fat, "::/" + path.name, path)
    need(layout._digest_file(fit) == expected_fit, "Cvitek model FAT FIT readback differs")
    need(manifest.read_bytes() == ordinary._encoded({
        "board_target": profile.target, "model_only": True, "fit": expected_fit,
        "resident_loader_admission_verified": False, "permits_hardware_publication": False,
    }), "Exact Cvitek model FAT manifest required")
    return fit.read_bytes()


def _check_fit(raw, profile, public, pins):
    capacity = profile.card_bytes - layout.BOOT_OFFSET
    tree = parse_fdt(raw, record_structure=True, limits=FdtLimits(max_total_bytes=capacity, max_property_bytes=capacity))
    configuration = profile.tag + "-qemu-idle"
    conf = "/configurations/" + configuration
    signature = conf + "/signature-1"
    paths = {role: "/images/" + name for role, name in FIT_MEMBERS.items()}
    signed = ("/", conf, *(node for path in paths.values() for node in (path, path + "/hash-1")))
    need({node.path for node in tree.nodes} == {*signed, "/images", "/configurations", signature}
         and tree.ascii_string("/configurations", "default") == configuration
         and {prop.name for prop in tree.require_node(conf).properties} == {"description", *FIT_MEMBERS}
         and all(tree.ascii_string(conf, role) == name for role, name in FIT_MEMBERS.items())
         and tree.ascii_string(signature, "key-name-hint") == profile.tag + "-qemu-only"
         and tree.string_list(signature, "sign-images") == tuple(FIT_MEMBERS),
         "Exact signed Cvitek model configuration required")
    verify_fit_configuration_signature(raw, tree, signature, signed, public)
    types = {"kernel": "kernel", "ramdisk": "ramdisk", "fdt": "flat_dt"}
    for role, path in paths.items():
        data = tree.require_property(path, "data")
        strings = {"type": types[role], "arch": "arm64", "compression": "gzip" if role == "kernel" else "none"}
        if role != "fdt":
            strings["os"] = "linux"
        fields = {"description", "data", *strings}
        if role == "kernel":
            fields.update(("load", "entry"))
            need(tree.u32_cells(path, "load") == tree.u32_cells(path, "entry") == (0x40200000,),
                 "Exact Cvitek model kernel load and entry required")
        digest = sha256(data)
        need({prop.name for prop in tree.require_node(path).properties} == fields
             and all(tree.ascii_string(path, field) == value for field, value in strings.items())
             and tree.ascii_string(path + "/hash-1", "algo") == "sha256"
             and tree.require_property(path + "/hash-1", "value") == digest.digest()
             and {"bytes": len(data), "sha256": digest.hexdigest()} == pins[FIT_MEMBERS[role]],
             f"Exact Cvitek model {role} member required")


def process_package(board_target, package, receipt_sha256, *, output=None):
    """Verify exact ordinary media and optionally publish a checked, new copy."""
    ordinary._require_backend()
    profile = PROFILES[board_target]
    need(re.fullmatch(r"[a-f0-9]{64}", receipt_sha256), "An independently retained model receipt SHA-256 is required")
    with ExitStack() as resources:
        source = ordinary._Directory(ordinary._canonical(package))
        resources.callback(source.close)
        roster = {*ROLE_LIMITS, layout.RECEIPT_NAME}
        need(set(os.listdir(source.fd)) == roster, "Exact Cvitek model bundle namespace required")
        receipt = _open(source, layout.RECEIPT_NAME, 65536, resources)
        need(receipt.sha == receipt_sha256, "Selected model receipt differs from the independently supplied SHA-256")
        body = b"".join(receipt.chunks())
        report = json.loads(body)
        need(type(report) is dict and body == ordinary._encoded(report), "Canonical Cvitek model receipt required")
        files = _check_receipt(report, profile)

        parent = None
        if output is not None:
            output = ordinary._canonical(output)
            parent = ordinary._Directory(output.parent)
            resources.callback(parent.close)
            layout._owned(parent)
            need(not output.exists(), "Choose a new ordinary model output directory")
        work = Path(resources.enter_context(TemporaryDirectory(prefix=".dcent-cvitek-nopic-", dir=parent.path if parent else None)))
        stage = ordinary._Directory(work, parent=parent)
        resources.callback(stage.close)
        for name, expected in files.items():
            held = _open(source, name, ROLE_LIMITS[name], resources)
            need({"bytes": held.size, "sha256": held.sha} == expected, f"Cvitek model bundle member differs for {name}")
            ordinary._write(stage, name, held.chunks())
            held.check()
            need(layout._digest_file(work / name) == expected, f"Cvitek model staged readback differs for {name}")
        bootargs = f"rdinit=/init panic=-1 dcent.model={profile.tag}-{profile.stock.release}-idle-v1\n"
        need((work / "BOOTARGS.txt").read_bytes() == bootargs.encode(), "Exact Cvitek model boot arguments required")
        trust = layout._verify_fit_key(work, profile.tag + "-qemu-only")
        _check_fit(_read_card(work, profile, report["fit"]), profile, trust, report["fit_members"])
        receipt.check()
        source.check()
        need(set(os.listdir(source.fd)) == roster, "Cvitek model bundle namespace changed during verification")
        if parent is not None:
            layout._publish(parent, output, work, files, report, resources)
    kind = "cvitek_model" if board_target in STANDARD_PROFILES else "cvitek_nopic_model"
    state = "prepared" if output is not None else "verified"
    witness = ({"product_stock_lineage": LINEAGE[board_target]} if board_target in STANDARD_PROFILES
               else {"stock_hashboard_selectors": report["nopic_variant_evidence"]["stock_hashboard_selectors"]})
    if profile.legacy_root is not None:
        witness["embedded_hashboard_witness"] = "product_stock_lineage" in report
    if board_target == s19k_reference.CVITEK_TARGET:
        witness["model_reference"] = report["model_reference"]
    return {"state": f"signed_{kind}_{state}",
            "board_target": board_target, "receipt_sha256": receipt_sha256, "fit_required_key_verified": True,
            **witness,
            "sources": files, "output": str(output) if output is not None else None, "read_only_media": True,
            "model_only": True, "permits_hardware_publication": False, "device_contact": "none"}
