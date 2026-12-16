# SPDX-License-Identifier: GPL-3.0-only
"""Authenticate exact Amlogic management media and required-key FITs."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import stat
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from ..bmu.identity import identity_for_header_hash
from . import am3_bb_volatile_model as media
from . import current_sd_copy as ordinary
from .am3_bb_execution_media import read_exact_fat16_files
from .amlogic_model_lineage import (
    MODEL_DAEMON_PATH,
    S19_CLASSIC_DAEMON_SHA256,
    S19_CLASSIC_PREDECESSOR,
    S19J_PRO_PLUS_NOPIC_PREDECESSOR,
    S19J_PRO_PREDECESSOR,
    T21_LAB_ARCHIVE,
    T21_LAB_RECEIPT_SHA256,
    PublishedPredecessor,
)
from .amlogic_s19_stock_boot_inputs import (
    PRODUCT_WITNESSES, S19J_PRO_NOPIC as S19J_PRO_NOPIC_STOCK, SOURCE_BY_TARGET as AML_STOCK_SOURCES, T21 as T21_STOCK,
)
from .classic_aml_candidate import cpio_entries, gunzip
from .fit_configuration_signature import verify_fit_configuration_signature
from .flattened_device_tree import FdtLimits, parse_fdt
from .native_sd_image import read_direct_snapshot

_MANAGEMENT_DESCRIPTOR = "MODEL.json"
_MANAGEMENT_SIGNATURE = "MODEL.sig"
_KERNEL = "kernel.Image"
_RAMDISK = "rootfs.cpio.gz"
_KERNEL_SHA256 = "48c7d161b85252c3e40be2758796015ad11f8f2022eddf203bb33e22692ee159"
_DEVELOPMENT_ARCHIVE_SHA256 = "8f15110ff5be37f10bfd2a6904adaa74cca03cdcc495c0bea641f190c549e696"
_PAYLOAD_LIMIT = 40 * media.MIB


@dataclass(frozen=True)
class ModelProfile:
    target: str
    platform: str
    slug: str
    title: str
    release: str
    label: bytes
    configuration: str
    stock_header: int | None
    config_sha256: str
    arch: str = "arm64"
    compression: str = "none"
    load_address: int = 0x40200000
    bootargs: str = "console=ttyAMA0,115200 rdinit=/init panic=-1"
    predecessor: PublishedPredecessor | None = None
    model_variant: str | None = None
    daemon_sha256: str | None = None
    stock_release_identity: dict[str, str] | None = None
    lab_archive: dict | None = None
    lab_receipt_sha256: str | None = None
    ramdisk_sha256: str | None = None

    @property
    def stock(self) -> dict[str, str] | None:
        if self.stock_release_identity is not None:
            return self.stock_release_identity
        if self.stock_header is None:
            return None
        identity = identity_for_header_hash(self.stock_header)
        if identity is None:
            raise ValueError(f"The exact {self.title} {self.release} stock identity is missing")
        return {"name": Path(identity.artifact).name, "sha256": identity.artifact_sha256, "subtype": identity.identity}

    @property
    def key(self) -> str:
        return self.slug + "-qemu"

    @property
    def description(self) -> str:
        description = f"DCENT_OS {self.title} {self.release} QEMU model"
        stock = self.stock
        return f"{description} stock {stock['sha256']}" if stock is not None else description

    @property
    def fit_variant(self) -> tuple[str, str]:
        if self.model_variant is not None:
            return "dcent,model-variant", self.model_variant
        stock = self.stock
        assert stock is not None
        return "dcent,stock-subtype", stock["subtype"]

    def identity(self) -> dict:
        if self.predecessor is not None:
            lineage = {"model_variant": self.model_variant, "published_predecessor": self.predecessor.receipt()}
            if self.stock is not None:
                lineage["stock_identity"] = self.stock
            return lineage
        return {"stock_identity": self.stock}

    @property
    def management_schema(self) -> str:
        return f"dcentos.{self.slug}-amlogic-management-model/v1"


MODEL = ModelProfile(
    target="amlogic-s23",
    platform="am3-aml-s23",
    slug="s23-hydro",
    title="S23 Hydro",
    release="FR-1.29",
    label=b"DCENTS23HYD",
    configuration="amlogic-s23-hydro-qemu",
    stock_header=0x97605662F4CB290B,
    config_sha256="fafa2e52ef6b1f9d5efd6631cea5aedd32b11cdacb5664d7606bb2f199008523",
)
U3S23H = ModelProfile(
    target="amlogic-u3s23h",
    platform="am3-aml-u3s23h",
    slug="u3s23h",
    title="U3S23H",
    release="FR-1.38",
    label=b"DCENTU3S23H",
    configuration="amlogic-u3s23h-qemu",
    stock_header=0x630BD9942133E403,
    config_sha256="2b3eef15104f359e609e316440542f4d0924e14b447e7fab62f3c56884f83270",
)
S19_CLASSIC = ModelProfile(
    target="am3-s19-classic",
    platform="am3-aml-s19-classic",
    slug="s19-nbs1902",
    title="S19 Classic",
    release="NBS1902",
    label=b"DCENTS19NBS",
    configuration="amlogic-s19-classic-qemu",
    stock_header=None,
    config_sha256="f4f265089a908d6032e4a8316c6a77bea165ac8625d365e43effd7a486ea24a2",
    predecessor=S19_CLASSIC_PREDECESSOR,
    model_variant="NBS1902",
    daemon_sha256=S19_CLASSIC_DAEMON_SHA256,
)
S19J_PRO_PLUS_NOPIC = ModelProfile(
    target="am3-s19jpro-plus-nopic", platform="am3-aml-s19jpro-plus-nopic", slug="s19j-pro-plus-nopic-aml",
    title="S19j Pro Plus NoPIC Amlogic", release="BHB42612", label=b"DCENT42612 ",
    configuration="amlogic-s19j-pro-plus-nopic-qemu", stock_header=None,
    config_sha256="5f7e755ee557a9243690b03abafe50db35fc17d29e32ad36f980e8fb25556cad",
    predecessor=S19J_PRO_PLUS_NOPIC_PREDECESSOR, model_variant="BHB42612", daemon_sha256=S19_CLASSIC_DAEMON_SHA256,
)
S19J_PRO_NOPIC_STOCK_TARGET = S19J_PRO_NOPIC_STOCK.target
_S19J_PRO_NOPIC_PINS = {
    "42603": "393a47e1158d5b3691d52b5296573e2984bfefac3fca6229502b7286cf3d1295",
    "42631": "e1cf45327938adcf51522f8a24e9a285a3626f7b5a5329ba4a5d69239bba9d38",
    "42651": "1a631c82812838cf434d2590359ad098a11d68becd2c7937acec1333a90abed7",
}
_S19J_PRO_PRODUCT = PRODUCT_WITNESSES[S19J_PRO_NOPIC_STOCK_TARGET]
S19J_PRO_NOPIC_MODELS = tuple(
    ModelProfile(
        target=f"{S19J_PRO_NOPIC_STOCK_TARGET}-bhb{code}", platform=f"am3-aml-s19jpro-nopic-bhb{code}",
        slug=f"s19jpro-bhb{code}-aml", title="S19j Pro NoPIC Amlogic", release=f"BHB{code}",
        label=f"DCENT{code} ".encode("ascii"), configuration=f"amlogic-s19jpro-nopic-bhb{code}-qemu",
        stock_header=None, config_sha256=digest, predecessor=S19J_PRO_PREDECESSOR,
        daemon_sha256=S19_CLASSIC_DAEMON_SHA256, model_variant=f"BHB{code}",
        stock_release_identity={
            "name": AML_STOCK_SOURCES[S19J_PRO_NOPIC_STOCK_TARGET], "sha256": S19J_PRO_NOPIC_STOCK.source_sha256,
            "subtype": S19J_PRO_NOPIC_STOCK.subtype, "member_sha256": S19J_PRO_NOPIC_STOCK.merge.sha256,
            "topology_subtype": _S19J_PRO_PRODUCT.subtype,
            "topology_sha256": _S19J_PRO_PRODUCT.nopic_variant.topology_sha256,
        },
    )
    for code, digest in _S19J_PRO_NOPIC_PINS.items()
)
S21_PLUS_PLUS = ModelProfile(
    target="amlogic-s21plusplus", platform="am3-aml-s21plusplus", slug="s21-plus-plus",
    title="S21++", release="FR-1.6", label=b"DCENTS21PP ", configuration="amlogic-s21-plus-plus-qemu",
    stock_header=0x09D01FBDA379D0B2, config_sha256="4189a851a45bf27308e70a8f05ec1a4bffd76f7f24b80c4673af554cd2a3bd4f",
    daemon_sha256=S19_CLASSIC_DAEMON_SHA256,
)
S21_PRO_PLUS = ModelProfile(
    target="amlogic-s21proplus", platform="am3-aml-s21proplus", slug="s21-pro-plus",
    title="S21 Pro+", release="FR-1.88", label=b"DCENTS21PRP", configuration="amlogic-s21-pro-plus-qemu",
    stock_header=0x55F1D49CEF9C579D, config_sha256="a58c0bd93f0f0e9365f4cf79426170e5c92caf8c3afc22f85ea5479425881ddb",
    daemon_sha256=S19_CLASSIC_DAEMON_SHA256,
)
T21 = ModelProfile(
    target=T21_STOCK.target, platform="am3-aml-t21", slug="t21-aml",
    title="T21 Amlogic", release="FR-1.20", label=b"DCENTT21AML", configuration="amlogic-t21-aml-qemu",
    stock_header=None, config_sha256="1265e9dd9ceebb9488c8561275628066c1e11c64b8e8ec6276161ad6355e5b37",
    daemon_sha256=S19_CLASSIC_DAEMON_SHA256, lab_archive=T21_LAB_ARCHIVE, lab_receipt_sha256=T21_LAB_RECEIPT_SHA256,
    ramdisk_sha256="736691604bece5320ca7b4abfb907c04971e015fcbe696177512cffe934a77e5",
    stock_release_identity={"name": AML_STOCK_SOURCES[T21_STOCK.target], "sha256": T21_STOCK.source_sha256,
                            "subtype": T21_STOCK.subtype},
)
PROFILES = {profile.target: profile for profile in (MODEL, U3S23H)}
BOOT_BUNDLE_PROFILES = {**PROFILES, S21_PLUS_PLUS.target: S21_PLUS_PLUS, S21_PRO_PLUS.target: S21_PRO_PLUS,
                        T21.target: T21, S19J_PRO_PLUS_NOPIC.target: S19J_PRO_PLUS_NOPIC,
                        **{profile.target: profile for profile in S19J_PRO_NOPIC_MODELS}}
MANAGEMENT_MEDIA_PROFILES = {**BOOT_BUNDLE_PROFILES, S19_CLASSIC.target: S19_CLASSIC}
TARGET = MODEL.target
PLATFORM = MODEL.platform
STOCK = MODEL.stock
FIT = media.PREFIX + "sdboot.itb"
FIT_LIMIT = 40 * media.MIB
ROLES = {"kernel": "linux", "fdt": "board", "ramdisk": "root"}


def _management_pin(body: bytes) -> dict:
    return {"size": len(body), "sha256": sha256(body).hexdigest()}


def verify_management(directory: Path, trusted_key: Path, *, model: ModelProfile = MODEL) -> dict:
    """Check the independently trusted signed management manifest and ramdisk roles."""
    anchored = ordinary._backend_available()
    with ordinary._resources() as resources:
        def read(path, limit):
            if anchored:
                return media.read_file(path, limit, resources)
            return read_direct_snapshot(path.expanduser(), limit, label="Amlogic management input")

        raw = read(directory / _MANAGEMENT_DESCRIPTOR, 8192)
        signature = read(directory / _MANAGEMENT_SIGNATURE, 64)
        key = load_pem_public_key(read(trusted_key, 8192))
        if not isinstance(key, Ed25519PublicKey) or len(signature) != 64:
            raise ValueError("Independent Ed25519 management key and detached signature required")
        try:
            key.verify(signature, raw)
        except InvalidSignature as error:
            raise ValueError(f"Signed {model.title} management manifest does not match the independent key") from error
        document = json.loads(raw)
        stock = model.stock
        predecessor = model.predecessor.receipt() if model.predecessor is not None else None
        if (not isinstance(document, dict) or document.get("schema") != model.management_schema
                or document.get("board_target") != model.target or document.get("platform") != model.platform
                or document.get("stock_identity_evidence") != stock or document.get("published_predecessor") != predecessor
                or document.get("hardware_policy") != "management-only" or document.get("network") != "isolated-loopback"
                or document.get("physical_boot_authorized") is not False or document.get("install_authorized") is not False):
            raise ValueError(f"Signed {model.title} management identity or authority differs")
        source = document.get("source_development_archive")
        payloads = document.get("payloads")
        source_matches = (source == model.lab_archive if model.lab_archive is not None
                          else isinstance(source, dict) and source.get("sha256") == _DEVELOPMENT_ARCHIVE_SHA256)
        if (not source_matches or document.get("source_lab_receipt_sha256") != model.lab_receipt_sha256
                or not isinstance(payloads, dict) or payloads.keys() != {_KERNEL, _RAMDISK}):
            raise ValueError(f"Signed {model.title} management lineage or payload names differ")
        bodies = {name: read(directory / name, _PAYLOAD_LIMIT) for name in payloads}
        if ({name: _management_pin(body) for name, body in bodies.items()} != payloads
                or payloads[_KERNEL]["sha256"] != _KERNEL_SHA256
                or (model.ramdisk_sha256 is not None and payloads[_RAMDISK]["sha256"] != model.ramdisk_sha256)):
            raise ValueError(f"Signed {model.title} management kernel or ramdisk differs")
        entries = cpio_entries(gunzip(bodies[_RAMDISK], 256 * media.MIB))
        indexed = {name.removeprefix("./"): (fields, body) for name, (fields, body) in entries.items()}
        if len(indexed) != len(entries):
            raise ValueError(f"Duplicate normalized {model.title} ramdisk path")
        if model.daemon_sha256 is not None:
            fields, daemon = indexed.get(MODEL_DAEMON_PATH, ([], b""))
            digest = _management_pin(daemon)
            if (fields[1:5] != [stat.S_IFREG | 0o755, 0, 0, 1] or digest["sha256"] != model.daemon_sha256
                    or document.get("model_daemon") != digest):
                raise ValueError(f"Signed {model.title} daemon protection or bytes differ")
        settings = {
            "etc/dcentos/board_target": f"{model.target}\n".encode(),
            "etc/dcentos/platform": f"{model.platform}\n".encode(),
            "etc/dcentos-platform": f"{model.platform}\n".encode(),
            "etc/dcentos/mutation_policy": b"management-only\n",
        }
        stock_marker = "etc/dcentos/model_stock_witness.json"
        if stock is not None:
            settings[stock_marker] = (json.dumps(stock, sort_keys=True) + "\n").encode()
        elif stock_marker in indexed:
            raise ValueError(f"Signed {model.title} ramdisk contains a foreign stock witness")
        pins = {name: sha256(body).hexdigest() for name, body in settings.items()}
        pins["etc/dcentrald.toml"] = model.config_sha256
        for name, digest in pins.items():
            fields, body = indexed.get(name, ([], b""))
            if fields[1:5] != [stat.S_IFREG | 0o644, 0, 0, 1] or sha256(body).hexdigest() != digest:
                raise ValueError(f"Signed {model.title} ramdisk protection or content differs for {name}")
        return document


def verify_local_model(image: Path, fit_key: Path, raw_sha256: str, model_dir: Path, model_key: Path, *,
                       output: Path | None = None, model: ModelProfile = MODEL) -> dict:
    expected = verify_management(model_dir, model_key, model=model)
    return verify_card(image, fit_key, raw_sha256, expected, output=output, model=model)


def verify_s19j_pro_nopic_stock_lineage(model: ModelProfile, stock: dict) -> None:
    """Check an authenticated stock receipt against the exact Amlogic model."""
    if model not in S19J_PRO_NOPIC_MODELS:
        raise ValueError("Select an exact S19j Pro NoPIC Amlogic model.")
    expected = model.stock
    lineage = stock.get("signed_zynq_product_lineage", {})
    if (stock.get("selected_inner_bmu_and_component_signatures_verified") is not True
            or stock.get("source_bmu", {}).get("sha256") != expected["sha256"]
            or stock.get("stock_subtype") != expected["subtype"]
            or stock.get("selected_inner_bmu", {}).get("sha256") != expected["member_sha256"]
            or lineage.get("selected_inner_bmu", {}).get("variant") != expected["topology_subtype"]
            or lineage.get("stock_topology_sha256") != expected["topology_sha256"]
            or model.model_variant not in lineage.get("stock_hashboard_selectors", ())):
        raise ValueError("The authenticated Bitmain carrier or hashboard topology differs from the development card profile.")


def verify_fit(data, trust, expected, *, model: ModelProfile = MODEL):
    tree = parse_fdt(data, record_structure=True, limits=FdtLimits(
        max_total_bytes=FIT_LIMIT, max_property_bytes=FIT_LIMIT, max_nodes=16,
        max_properties=64, max_depth=5, max_structure_regions=128,
    ))
    config = f"/configurations/{model.configuration}"
    signature = config + "/signature-1"
    paths = {role: "/images/" + name for role, name in ROLES.items()}
    signed = ("/", config, *(part for node in paths.values() for part in (node, node + "/hash-1")))
    if ({node.path for node in tree.nodes} != {*signed, "/images", "/configurations", signature}
            or tree.ascii_string("/", "description") != model.description
            or tree.ascii_string("/configurations", "default") != model.configuration
            or {prop.name for prop in tree.require_node(config).properties} != set(ROLES)
            or any(tree.ascii_string(config, role) != name for role, name in ROLES.items())
            or tree.ascii_string(signature, "key-name-hint") != model.key
            or tree.string_list(signature, "sign-images") != tuple(ROLES)):
        raise ValueError(f"Exact signed {model.title} configuration required")
    verify_fit_configuration_signature(data, tree, signature, signed, trust)

    images = {}
    for role, node in paths.items():
        body = tree.require_property(node, "data")
        fields = {"type": "flat_dt" if role == "fdt" else role, "arch": "arm64", "compression": "none"}
        if role != "fdt":
            fields["os"] = "linux"
        layout = {"description", "data", *fields}
        if role == "kernel":
            layout.update(("load", "entry"))
            if any(tree.u32_cells(node, name) != (model.load_address,) for name in ("load", "entry")):
                raise ValueError(f"{model.title} model kernel load or entry differs")
        if ({prop.name for prop in tree.require_node(node).properties} != layout
                or any(tree.ascii_string(node, name) != value for name, value in fields.items())
                or tree.ascii_string(node + "/hash-1", "algo") != "sha256"
                or tree.require_property(node + "/hash-1", "value") != sha256(body).digest()):
            raise ValueError(f"{model.title} signed {role} layout or digest differs")
        images[role] = body

    payloads = expected["payloads"]
    if (_management_pin(images["kernel"]) != payloads[_KERNEL]
            or _management_pin(images["ramdisk"]) != payloads[_RAMDISK]):
        raise ValueError(f"FIT does not contain the independently signed {model.title} management payloads")
    guest = parse_fdt(images["fdt"], limits=FdtLimits(max_total_bytes=media.MIB, max_property_bytes=media.MIB))
    variant_property, variant = model.fit_variant
    if model.model_variant is not None and any(prop.name == "dcent,stock-subtype" for prop in guest.require_node("/chosen").properties):
        raise ValueError(f"Signed {model.title} device tree contains a foreign stock witness")
    if ("linux,dummy-virt" not in guest.string_list("/", "compatible")
            or guest.ascii_string("/chosen", "dcent,model-target") != model.target
            or guest.ascii_string("/chosen", variant_property) != variant
            or guest.ascii_string("/chosen", "bootargs") != model.bootargs):
        raise ValueError(f"Exact {model.title} QEMU guest device tree required")
    return {role: media.pin(body) for role, body in images.items()}


def _card_manifest(data, trust, expected, model):
    return {"schema": f"dcentos.{model.slug}-fit-model-card/v1", "board_target": model.target, **model.identity(),
            "components": verify_fit(data, trust, expected, model=model), "fit": media.pin(data), "model_only": True,
            "physical_boot_verified": False, "boot_or_install_authority": False}


def _verify_portable_card(image, key, raw_sha256, expected, model, *, output=None):
    def verify(staged, trust):
        if staged.read(media.SECTOR_BYTES) != media.image_mbr():
            raise ValueError("Amlogic model card partition table differs")
        header = staged.read(media.SECTOR_BYTES)
        if struct.unpack_from("<I", header, 28)[0] != media.P1_START:
            raise ValueError("Amlogic model FAT partition offset differs")
        files = read_exact_fat16_files(staged, offset=media.SECTOR_BYTES, size=media.FAT_BYTES, label=model.label,
                                       directories={media.PREFIX.rstrip("/")}, file_limits={FIT: FIT_LIMIT})
        return _card_manifest(files[FIT], trust, expected, model), {}

    return media.verify_model_on_host(image, key, raw_sha256, verify, output=output,
                                      key_type=RSAPublicKey, label=f"{model.title} card")


def verify_card(image, key, raw_sha256, expected, output=None, *, model: ModelProfile = MODEL):
    if not ordinary._backend_available():
        return _verify_portable_card(image, key, raw_sha256, expected, model, output=output)

    def verify(candidate, trust, scratch, _resources):
        if candidate.sha != raw_sha256:
            raise ValueError(f"{model.title} card differs from the independent raw image digest")
        data = media.extract_image(candidate, scratch, model, limits={FIT: FIT_LIMIT})[FIT]
        return _card_manifest(data, trust, expected, model), {}

    report = media.verify_portable_model(image, key, raw_sha256, verify, output=output, key_type=RSAPublicKey)
    if output is not None:
        report["full_output_readback"] = True
    return report
