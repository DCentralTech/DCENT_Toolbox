# SPDX-License-Identifier: GPL-3.0-only
"""Verify signed S19 XP+ air Xilinx and Cvitek QEMU SD cards on ordinary files."""

from __future__ import annotations

from dataclasses import dataclass
import gzip
from hashlib import sha256
from pathlib import Path
import stat

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from . import am3_bb_volatile_model as media
from .classic_aml_candidate import cpio_entries, gunzip
from .fit_configuration_signature import verify_fit_configuration_signature
from .flattened_device_tree import FdtLimits, parse_fdt


FIT_NAME = media.PREFIX + "sdboot.itb"
FIT_LIMIT = 24 * media.MIB
# Released ePIC Xilinx FIT package used to observe the BHB68707 topology.
PROVENANCE_SHA256 = "621ca02327743b67e996679270bd04df1be27619c3338afc907afdc1f4152fbe"
ROLES = {"kernel": "linux", "fdt": "board", "ramdisk": "root"}


@dataclass(frozen=True)
class Model:
    target: str
    arch: str
    label: bytes
    key: str
    compression: str
    load_address: int
    dt_compatible: str
    console: str
    kernel_sha256: str
    init_sha256: str

    @property
    def configuration(self):
        return self.target + "-qemu"

    @property
    def identity(self):
        return (self.target + "\nBHB68707\nBM1368\n3\n108\n2\nAPW11A\n").encode("ascii")

    @property
    def bootargs(self):
        return f"console={self.console},115200 rdinit=/init panic=-1"

    @property
    def description(self):
        return f"DCENT_OS {self.target} BHB68707 QEMU model source {PROVENANCE_SHA256}"


XILINX = Model(
    "am2-s19xpplus", "arm", b"DCENTXPXIL ", "xpplus-xilinx-qemu", "none", 0x02000000,
    "xlnx,zynq-7000", "ttyPS0", "5ea2d8611de681f45fad52cae76139df45e30c11add824d6636a96a517968d63",
    "1a70b6c63c2e8fd2d88a43d45bc33313eec11d06f4d9b35030dffd9eed66b0f0",
)
CVITEK = Model(
    "cv1835-s19xpplus", "arm64", b"DCENTXPCV  ", "xpplus-cvitek-qemu", "gzip", 0x40200000,
    "linux,dummy-virt", "ttyAMA0", "70a67f410a4e16ea1fc5e5536d5edc0a648c75be4031d83c0837723c8d8f4d23",
    "cec43630c7397a366233d072f3b2c11925af1a4a5332105d5e932942917fcedb",
)
PROFILES = {profile.target: profile for profile in (XILINX, CVITEK)}


def ramdisk(init: bytes, model: Model) -> bytes:
    if sha256(init).hexdigest() != model.init_sha256:
        raise ValueError("Exact source-built XP+ model init required")
    raw = media.cpio({
        "dev": (stat.S_IFDIR | 0o755, b"", 0, 0),
        "dev/console": (stat.S_IFCHR | 0o600, b"", 5, 1),
        "init": (stat.S_IFREG | 0o755, init, 0, 0),
        "model-identity": (stat.S_IFREG | 0o444, model.identity, 0, 0),
    })
    return gzip.compress(raw, mtime=0)


def verify_fit(raw: bytes, trust: RSAPublicKey, model: Model) -> dict:
    if not isinstance(trust, RSAPublicKey) or trust.key_size != 2048:
        raise ValueError("Independent RSA-2048 model public key required")
    tree = parse_fdt(raw, record_structure=True, limits=FdtLimits(
        max_total_bytes=FIT_LIMIT, max_property_bytes=FIT_LIMIT, max_nodes=16,
        max_properties=64, max_depth=5, max_structure_regions=128,
    ))
    conf = "/configurations/" + model.configuration
    signature = conf + "/signature-1"
    paths = {role: "/images/" + name for role, name in ROLES.items()}
    signed = ("/", conf, *(node for path in paths.values() for node in (path, path + "/hash-1")))
    if ({node.path for node in tree.nodes} != {*signed, "/images", "/configurations", signature}
            or tree.ascii_string("/", "description") != model.description
            or tree.ascii_string("/configurations", "default") != model.configuration
            or {prop.name for prop in tree.require_node(conf).properties} != set(ROLES)
            or any(tree.ascii_string(conf, role) != name for role, name in ROLES.items())
            or tree.ascii_string(signature, "key-name-hint") != model.key
            or tree.string_list(signature, "sign-images") != tuple(ROLES)):
        raise ValueError("Exact signed XP+ controller configuration required")
    verify_fit_configuration_signature(raw, tree, signature, signed, trust)

    bodies = {}
    types = {"kernel": "kernel", "fdt": "flat_dt", "ramdisk": "ramdisk"}
    for role, path in paths.items():
        data = tree.require_property(path, "data")
        expected = {"arch": model.arch, "type": types[role],
                    "compression": model.compression if role == "kernel" else "none"}
        if role != "fdt":
            expected["os"] = "linux"
        fields = {"data", "description", *expected}
        if role == "kernel":
            fields.update(("load", "entry"))
            if tree.u32_cells(path, "load") != (model.load_address,) or tree.u32_cells(path, "entry") != (model.load_address,):
                raise ValueError("Exact XP+ model kernel load and entry required")
        if ({prop.name for prop in tree.require_node(path).properties} != fields
                or any(tree.ascii_string(path, name) != value for name, value in expected.items())
                or tree.ascii_string(path + "/hash-1", "algo") != "sha256"
                or tree.require_property(path + "/hash-1", "value") != sha256(data).digest()):
            raise ValueError(f"Signed XP+ model {role} layout or hash differs")
        bodies[role] = data

    if sha256(bodies["kernel"]).hexdigest() != model.kernel_sha256:
        raise ValueError("Exact source-built XP+ model kernel required")
    guest = parse_fdt(bodies["fdt"], limits=FdtLimits(max_total_bytes=1024**2, max_property_bytes=1024**2))
    if (model.dt_compatible not in guest.string_list("/", "compatible")
            or guest.ascii_string("/chosen", "dcent,model-target") != model.target
            or guest.ascii_string("/chosen", "bootargs") != model.bootargs):
        raise ValueError("Exact XP+ model virtual device tree required")
    archive = gunzip(bodies["ramdisk"], 2 * media.MIB)
    _, init = cpio_entries(archive).get("init", (None, b""))
    if bodies["ramdisk"] != ramdisk(init, model):
        raise ValueError("Exact XP+ model ramdisk identity and content required")
    return {role: media.pin(value) for role, value in bodies.items()}


def verify_local_model(target: str, image: Path, key: Path, expected_sha256: str, *, output: Path | None = None) -> dict:
    model = PROFILES.get(target)
    if model is None:
        raise ValueError("Exact S19 XP+ air model board target required")

    def verify(candidate, trust, scratch, _resources):
        if candidate.sha != expected_sha256:
            raise ValueError("XP+ model image differs from its independent SHA-256 pin")
        fit = media.extract_image(candidate, scratch, model, limits={FIT_NAME: FIT_LIMIT})[FIT_NAME]
        components = verify_fit(fit, trust, model)
        return {"schema": "dcentos.s19xpplus-fit-model/v1", "board_target": target, "hashboard": "BHB68707",
                "model_only": True, "physical_boot_verified": False, "boot_or_install_authority": False,
                "fit_configuration": model.configuration, "fit": media.pin(fit), "components": components}, {}

    return media.verify_portable_model(image, key, expected_sha256, verify, output=output, key_type=RSAPublicKey)
