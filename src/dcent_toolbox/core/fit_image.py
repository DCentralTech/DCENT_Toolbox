# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, immutable U-Boot FIT/ITB evidence verifier.

The verifier reuses the canonical Flattened Device Tree parser, validates a
held-proven embedded-data FIT subset, checks every SHA256 image hash, and
checks configuration/signature scope references. RSA signature bytes remain
explicitly unverified without a separately admitted public key.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import asdict, dataclass
from typing import Any, Optional

from dcent_toolbox.core.flattened_device_tree import (
    FdtDocument,
    FdtFormatError,
    FdtLimits,
    FdtNode,
    parse_fdt,
)


MAX_FIT_BYTES = 8 * 1024 * 1024
MAX_EMBEDDED_IMAGES = 64
MAX_CONFIGURATIONS = 64
MAX_INTEGRITY_NODES = 256

_ROOT_PROPERTIES = {"timestamp", "description", "#address-cells"}
_COMMON_IMAGE_PROPERTIES = {"description", "data", "type", "arch", "compression"}
_BOOT_IMAGE_PROPERTIES = _COMMON_IMAGE_PROPERTIES | {"os", "load", "entry"}
_FDT_IMAGE_PROPERTIES = _COMMON_IMAGE_PROPERTIES
_HASH_PROPERTIES = {"value", "algo"}
_CONFIGURATION_PROPERTIES = {"description", "kernel", "ramdisk", "fdt"}
_SIGNATURE_PROPERTIES = {
    "hashed-strings",
    "hashed-nodes",
    "timestamp",
    "signer-version",
    "signer-name",
    "value",
    "algo",
    "key-name-hint",
    "sign-images",
}


class FitImageError(ValueError):
    """The byte snapshot cannot support bounded FIT evidence."""


@dataclass(frozen=True)
class FitHashEvidence:
    """Verified embedded-image hash-node evidence."""

    node_name: str
    algorithm: str
    expected_hex: str
    computed_hex: str
    verified: bool


@dataclass(frozen=True)
class FitEmbeddedImageEvidence:
    """One bounded FIT image node without its payload bytes."""

    name: str
    description: str
    image_type: str
    architecture: str
    operating_system: Optional[str]
    compression: str
    load_address_hex: Optional[str]
    entry_address_hex: Optional[str]
    data_size: int
    data_sha256: str
    hashes: tuple[FitHashEvidence, ...]


@dataclass(frozen=True)
class FitSignatureEvidence:
    """Present and scope-coherent, but cryptographically unverified, signature."""

    node_name: str
    algorithm: str
    key_name_hint: str
    signature_size: int
    signature_sha256: str
    signer_name: str
    signer_version: str
    timestamp: int
    hashed_strings_start: int
    hashed_strings_size: int
    hashed_nodes: tuple[str, ...]
    sign_images: tuple[str, ...]
    declared_scope_coherent: bool
    cryptographically_verified: bool
    trust_anchor_admitted: bool
    status: str


@dataclass(frozen=True)
class FitConfigurationEvidence:
    """One FIT configuration and its exact embedded-image references."""

    name: str
    description: str
    kernel: str
    ramdisk: str
    fdt: str
    signatures: tuple[FitSignatureEvidence, ...]


@dataclass(frozen=True)
class FitImageEvidence:
    """Deterministic, non-authorizing evidence for one exact FIT image."""

    image_size: int
    image_sha256: str
    format: str
    fdt_version: int
    fdt_last_compatible_version: int
    description: str
    timestamp: int
    address_cells: int
    default_configuration: Optional[str]
    embedded_images: tuple[FitEmbeddedImageEvidence, ...]
    configurations: tuple[FitConfigurationEvidence, ...]
    embedded_image_count: int
    embedded_hash_count: int
    embedded_hash_verified_count: int
    configuration_count: int
    signature_present_count: int
    signature_declared_scope_coherent_count: int
    signature_cryptographically_verified_count: int
    verification_status: str
    embedded_hash_integrity_verified: bool
    authenticated: bool = False
    trust_anchor_admitted: bool = False
    signature_cryptographically_verified: bool = False
    external_data_supported: bool = False
    decompression_performed: bool = False
    boot_selection_authority: bool = False
    extraction_authority: bool = False
    materialization_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


def _properties(node: FdtNode) -> dict[str, bytes]:
    return {item.name: item.value for item in node.properties}


def _require_property_contract(node: FdtNode, expected: set[str], label: str) -> None:
    actual = {item.name for item in node.properties}
    if actual != expected:
        raise FitImageError(f"{label} property contract is unsupported")


def _ascii_string(value: bytes, label: str) -> str:
    if not value or value[-1] != 0 or b"\x00" in value[:-1]:
        raise FitImageError(f"{label} is not one NUL-terminated string")
    try:
        result = value[:-1].decode("ascii")
    except UnicodeDecodeError as exc:
        raise FitImageError(f"{label} is not ASCII") from exc
    if not result:
        raise FitImageError(f"{label} is empty")
    return result


def _string_list(value: bytes, label: str) -> tuple[str, ...]:
    if not value or value[-1] != 0:
        raise FitImageError(f"{label} is not a NUL-terminated string list")
    fields = value[:-1].split(b"\x00")
    if not fields or any(not field for field in fields):
        raise FitImageError(f"{label} contains an empty string")
    try:
        result = tuple(field.decode("ascii") for field in fields)
    except UnicodeDecodeError as exc:
        raise FitImageError(f"{label} is not ASCII") from exc
    if len(set(result)) != len(result):
        raise FitImageError(f"{label} contains a duplicate string")
    return result


def _u32(value: bytes, label: str) -> int:
    if len(value) != 4:
        raise FitImageError(f"{label} is not one u32 cell")
    return struct.unpack(">I", value)[0]


def _address(value: bytes, label: str, address_cells: int) -> str:
    expected_size = address_cells * 4
    if len(value) != expected_size:
        raise FitImageError(f"{label} width disagrees with FIT #address-cells")
    if address_cells == 1:
        number = struct.unpack(">I", value)[0]
    elif address_cells == 2:
        number = struct.unpack(">Q", value)[0]
    else:
        raise FitImageError(f"{label} uses an unsupported FIT address width")
    return f"0x{number:0{len(value) * 2}x}"


def _parent(path: str) -> str:
    result = path.rsplit("/", 1)[0]
    return result or "/"


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[1]


def _children(document: FdtDocument, parent: str) -> tuple[FdtNode, ...]:
    return tuple(node for node in document.nodes if node.path != parent and _parent(node.path) == parent)


def _embedded_image(
    document: FdtDocument,
    node: FdtNode,
    *,
    address_cells: int,
    require_hashes: bool = True,
) -> tuple[FitEmbeddedImageEvidence, tuple[str, ...]]:
    properties = _properties(node)
    if not _COMMON_IMAGE_PROPERTIES <= properties.keys():
        raise FitImageError("FIT image node lacks required embedded-data properties")
    image_type = _ascii_string(properties["type"], f"{node.path}:type")
    expected_properties = (
        _BOOT_IMAGE_PROPERTIES if image_type in {"kernel", "ramdisk"} else _FDT_IMAGE_PROPERTIES
    )
    if image_type not in {"kernel", "ramdisk", "flat_dt"}:
        raise FitImageError(f"unsupported FIT embedded-image type {image_type}")
    _require_property_contract(node, expected_properties, "FIT embedded-image")
    architecture = _ascii_string(properties["arch"], f"{node.path}:arch")
    if architecture not in {"arm", "arm64"}:
        raise FitImageError(f"unsupported FIT architecture {architecture}")
    compression = _ascii_string(properties["compression"], f"{node.path}:compression")
    data = properties["data"]
    if not data:
        raise FitImageError("FIT embedded image has an empty data property")

    if image_type == "flat_dt":
        if compression != "none":
            raise FitImageError("FIT flat_dt image must use no compression")
        operating_system = None
        load_address = None
        entry_address = None
    else:
        if compression not in {"gzip", "none"}:
            raise FitImageError("FIT boot image uses unsupported compression")
        operating_system = _ascii_string(properties["os"], f"{node.path}:os")
        if operating_system != "linux":
            raise FitImageError("FIT boot image does not declare Linux")
        image_address_cells = address_cells
        if (
            image_type == "ramdisk"
            and properties["load"] == bytes(4)
            and properties["entry"] == bytes(4)
        ):
            # The held mkimage output encodes the ramdisk's null address as one
            # cell even though the root declares two address cells.
            image_address_cells = 1
        load_address = _address(
            properties["load"],
            f"{node.path}:load",
            image_address_cells,
        )
        entry_address = _address(
            properties["entry"],
            f"{node.path}:entry",
            image_address_cells,
        )

    hash_nodes = _children(document, node.path)
    if (require_hashes and not hash_nodes) or len(hash_nodes) > MAX_INTEGRITY_NODES:
        raise FitImageError("FIT embedded image has no bounded hash-node set")
    hashes: list[FitHashEvidence] = []
    hash_paths: list[str] = []
    for hash_node in hash_nodes:
        if not _basename(hash_node.path).startswith(("hash@", "hash-")):
            raise FitImageError("FIT embedded image has a non-hash child")
        _require_property_contract(hash_node, _HASH_PROPERTIES, "FIT hash node")
        hash_properties = _properties(hash_node)
        algorithm = _ascii_string(hash_properties["algo"], f"{hash_node.path}:algo")
        if algorithm != "sha256":
            raise FitImageError(f"unsupported FIT hash algorithm {algorithm}")
        expected = hash_properties["value"]
        if len(expected) != hashlib.sha256().digest_size:
            raise FitImageError("FIT SHA256 hash value has the wrong size")
        computed = hashlib.sha256(data).digest()
        if expected != computed:
            raise FitImageError("FIT embedded-image SHA256 mismatch")
        hashes.append(
            FitHashEvidence(
                node_name=_basename(hash_node.path),
                algorithm=algorithm,
                expected_hex=expected.hex(),
                computed_hex=computed.hex(),
                verified=True,
            )
        )
        hash_paths.append(hash_node.path)

    return (
        FitEmbeddedImageEvidence(
            name=_basename(node.path),
            description=_ascii_string(properties["description"], f"{node.path}:description"),
            image_type=image_type,
            architecture=architecture,
            operating_system=operating_system,
            compression=compression,
            load_address_hex=load_address,
            entry_address_hex=entry_address,
            data_size=len(data),
            data_sha256=hashlib.sha256(data).hexdigest(),
            hashes=tuple(hashes),
        ),
        tuple(hash_paths),
    )


def _configuration(
    document: FdtDocument,
    node: FdtNode,
    *,
    root_timestamp: int,
    images: dict[str, FitEmbeddedImageEvidence],
    image_hash_paths: dict[str, tuple[str, ...]],
) -> FitConfigurationEvidence:
    _require_property_contract(node, _CONFIGURATION_PROPERTIES, "FIT configuration")
    properties = _properties(node)
    references = {
        key: _ascii_string(properties[key], f"{node.path}:{key}")
        for key in ("kernel", "ramdisk", "fdt")
    }
    expected_types = {"kernel": "kernel", "ramdisk": "ramdisk", "fdt": "flat_dt"}
    for key, reference in references.items():
        if reference not in images:
            raise FitImageError(f"FIT configuration references an unknown {key} image")
        if images[reference].image_type != expected_types[key]:
            raise FitImageError(f"FIT configuration {key} reference has the wrong image type")
    referenced_architectures = {
        images[reference].architecture for reference in references.values()
    }
    if len(referenced_architectures) != 1:
        raise FitImageError("FIT configuration references mixed image architectures")

    signature_nodes = _children(document, node.path)
    if not signature_nodes or len(signature_nodes) > MAX_INTEGRITY_NODES:
        raise FitImageError("FIT configuration has no bounded signature-node set")
    signatures: list[FitSignatureEvidence] = []
    for signature_node in signature_nodes:
        if not _basename(signature_node.path).startswith(("signature@", "signature-")):
            raise FitImageError("FIT configuration has a non-signature child")
        _require_property_contract(signature_node, _SIGNATURE_PROPERTIES, "FIT signature node")
        signature_properties = _properties(signature_node)
        algorithm = _ascii_string(
            signature_properties["algo"],
            f"{signature_node.path}:algo",
        )
        if algorithm != "sha256,rsa2048":
            raise FitImageError(f"unsupported FIT signature algorithm {algorithm}")
        signature_value = signature_properties["value"]
        if len(signature_value) != 256:
            raise FitImageError("FIT RSA-2048 signature value has the wrong size")
        timestamp = _u32(
            signature_properties["timestamp"],
            f"{signature_node.path}:timestamp",
        )
        if timestamp != root_timestamp:
            raise FitImageError("FIT signature timestamp disagrees with the root timestamp")
        hashed_strings = signature_properties["hashed-strings"]
        if len(hashed_strings) != 8:
            raise FitImageError("FIT signature hashed-strings is not two u32 cells")
        hashed_strings_start, hashed_strings_size = struct.unpack(">II", hashed_strings)
        if (
            hashed_strings_start != 0
            or hashed_strings_size == 0
            or hashed_strings_size > document.header.strings_size
        ):
            raise FitImageError("FIT signature hashed-strings range is invalid")
        sign_images = _string_list(
            signature_properties["sign-images"],
            f"{signature_node.path}:sign-images",
        )
        if set(sign_images) != set(references):
            raise FitImageError("FIT signature sign-images does not cover the configuration")
        hashed_nodes = _string_list(
            signature_properties["hashed-nodes"],
            f"{signature_node.path}:hashed-nodes",
        )
        expected_hashed_nodes = {"/", node.path}
        for key in sign_images:
            image_name = references[key]
            expected_hashed_nodes.add(f"/images/{image_name}")
            expected_hashed_nodes.update(image_hash_paths[image_name])
        if set(hashed_nodes) != expected_hashed_nodes:
            raise FitImageError("FIT signature hashed-nodes scope does not match references")
        signatures.append(
            FitSignatureEvidence(
                node_name=_basename(signature_node.path),
                algorithm=algorithm,
                key_name_hint=_ascii_string(
                    signature_properties["key-name-hint"],
                    f"{signature_node.path}:key-name-hint",
                ),
                signature_size=len(signature_value),
                signature_sha256=hashlib.sha256(signature_value).hexdigest(),
                signer_name=_ascii_string(
                    signature_properties["signer-name"],
                    f"{signature_node.path}:signer-name",
                ),
                signer_version=_ascii_string(
                    signature_properties["signer-version"],
                    f"{signature_node.path}:signer-version",
                ),
                timestamp=timestamp,
                hashed_strings_start=hashed_strings_start,
                hashed_strings_size=hashed_strings_size,
                hashed_nodes=hashed_nodes,
                sign_images=sign_images,
                declared_scope_coherent=True,
                cryptographically_verified=False,
                trust_anchor_admitted=False,
                status=(
                    "present-scope-coherent-not-cryptographically-verified-"
                    "no-admitted-public-key"
                ),
            )
        )

    return FitConfigurationEvidence(
        name=_basename(node.path),
        description=_ascii_string(properties["description"], f"{node.path}:description"),
        kernel=references["kernel"],
        ramdisk=references["ramdisk"],
        fdt=references["fdt"],
        signatures=tuple(signatures),
    )


def _analyze_fit_image(raw: bytes) -> FitImageEvidence:
    document = parse_fdt(
        raw,
        limits=FdtLimits(
            max_total_bytes=MAX_FIT_BYTES,
            max_nodes=512,
            max_properties=2048,
            max_property_bytes=MAX_FIT_BYTES,
            max_reservations=16,
            max_depth=8,
            max_name_bytes=256,
            max_path_bytes=2048,
        ),
    )
    root = document.require_node("/")
    images_container = document.require_node("/images")
    configurations_container = document.require_node("/configurations")
    _require_property_contract(root, _ROOT_PROPERTIES, "FIT root")
    _require_property_contract(images_container, set(), "FIT images container")
    configuration_container_properties = _properties(configurations_container)
    if set(configuration_container_properties) not in (set(), {"default"}):
        raise FitImageError("FIT configurations container property contract is unsupported")
    root_properties = _properties(root)
    root_timestamp = _u32(root_properties["timestamp"], "FIT root timestamp")
    address_cells = _u32(root_properties["#address-cells"], "FIT root #address-cells")
    if address_cells not in (1, 2):
        raise FitImageError("FIT root #address-cells is unsupported")

    image_nodes = _children(document, "/images")
    if not image_nodes or len(image_nodes) > MAX_EMBEDDED_IMAGES:
        raise FitImageError("FIT embedded-image count is outside bounded policy")
    images: list[FitEmbeddedImageEvidence] = []
    image_hash_paths: dict[str, tuple[str, ...]] = {}
    for node in image_nodes:
        image, hash_paths = _embedded_image(
            document,
            node,
            address_cells=address_cells,
        )
        images.append(image)
        image_hash_paths[image.name] = hash_paths
    image_map = {image.name: image for image in images}
    if len(image_map) != len(images):
        raise FitImageError("FIT contains duplicate embedded-image names")

    configuration_nodes = _children(document, "/configurations")
    if not configuration_nodes or len(configuration_nodes) > MAX_CONFIGURATIONS:
        raise FitImageError("FIT configuration count is outside bounded policy")
    configurations = tuple(
        _configuration(
            document,
            node,
            root_timestamp=root_timestamp,
            images=image_map,
            image_hash_paths=image_hash_paths,
        )
        for node in configuration_nodes
    )
    configuration_names = {configuration.name for configuration in configurations}
    if len(configuration_names) != len(configurations):
        raise FitImageError("FIT contains duplicate configuration names")
    referenced_images = {
        image_name
        for configuration in configurations
        for image_name in (configuration.kernel, configuration.ramdisk, configuration.fdt)
    }
    if referenced_images != set(image_map):
        raise FitImageError("FIT contains an embedded image outside all configurations")
    default_configuration = None
    if "default" in configuration_container_properties:
        default_configuration = _ascii_string(
            configuration_container_properties["default"],
            "FIT default configuration",
        )
        if default_configuration not in configuration_names:
            raise FitImageError("FIT default references an unknown configuration")

    expected_paths = {"/", "/images", "/configurations"}
    for node in image_nodes:
        expected_paths.add(node.path)
        expected_paths.update(image_hash_paths[_basename(node.path)])
    for configuration, node in zip(configurations, configuration_nodes):
        expected_paths.add(node.path)
        expected_paths.update(child.path for child in _children(document, node.path))
        if configuration.name != _basename(node.path):
            raise FitImageError("FIT configuration order/name drift")
    actual_paths = {node.path for node in document.nodes}
    if actual_paths != expected_paths:
        raise FitImageError("FIT contains nodes outside the bounded image/configuration schema")

    embedded_hash_count = sum(len(image.hashes) for image in images)
    signatures = [
        signature
        for configuration in configurations
        for signature in configuration.signatures
    ]
    return FitImageEvidence(
        image_size=len(raw),
        image_sha256=hashlib.sha256(raw).hexdigest(),
        format="u-boot-fit",
        fdt_version=document.header.version,
        fdt_last_compatible_version=document.header.last_compatible_version,
        description=_ascii_string(root_properties["description"], "FIT root description"),
        timestamp=root_timestamp,
        address_cells=address_cells,
        default_configuration=default_configuration,
        embedded_images=tuple(images),
        configurations=configurations,
        embedded_image_count=len(images),
        embedded_hash_count=embedded_hash_count,
        embedded_hash_verified_count=embedded_hash_count,
        configuration_count=len(configurations),
        signature_present_count=len(signatures),
        signature_declared_scope_coherent_count=sum(
            signature.declared_scope_coherent for signature in signatures
        ),
        signature_cryptographically_verified_count=0,
        verification_status=(
            "fit-fdt-schema-references-signature-declarations-and-embedded-sha256-verified-"
            "rsa-present-not-cryptographically-verified-no-admitted-key-not-authenticated"
        ),
        embedded_hash_integrity_verified=True,
    )


def analyze_fit_image(raw: bytes) -> FitImageEvidence:
    """Analyze one immutable embedded-data FIT snapshot without booting/extracting."""
    if type(raw) is not bytes:
        raise FitImageError("FIT image must be supplied as immutable bytes")
    if len(raw) > MAX_FIT_BYTES:
        raise FitImageError(f"FIT image exceeds the {MAX_FIT_BYTES}-byte analysis bound")
    try:
        return _analyze_fit_image(raw)
    except FitImageError:
        raise
    except FdtFormatError as exc:
        raise FitImageError(f"FIT FDT structure is invalid: {exc}") from exc


def inspect_single_role_fit(raw: bytes, role: str) -> FitEmbeddedImageEvidence:
    """Inspect the bounded single-role FIT layout carried by ePIC's Xilinx SWU.

    The outer update manifest supplies both FIT digests. This layout has no
    in-FIT hash or signature, and the returned evidence describes the payload.
    """
    if type(raw) is not bytes or role not in {"kernel", "ramdisk"}:
        raise FitImageError("Expected immutable kernel or ramdisk FIT bytes")
    limit = 32 * 1024 * 1024
    image_path = f"/images/{role}"
    config_path = "/configurations/def-conf"
    try:
        document = parse_fdt(raw, limits=FdtLimits(
            max_total_bytes=limit, max_property_bytes=limit, max_depth=4,
            max_nodes=8, max_properties=24, max_reservations=1,
        ))
    except FdtFormatError as exc:
        raise FitImageError(f"FIT FDT structure is invalid: {exc}") from exc
    expected_paths = {"/", "/images", image_path, "/configurations", config_path}
    if document.header.total_size != len(raw) or {node.path for node in document.nodes} != expected_paths:
        raise FitImageError("Single-role FIT node layout differs")
    root = document.require_node("/")
    _require_property_contract(root, _ROOT_PROPERTIES, "FIT root")
    properties = _properties(root)
    _u32(properties["timestamp"], "FIT root timestamp")
    _ascii_string(properties["description"], "FIT root description")
    if _u32(properties["#address-cells"], "FIT root #address-cells") != 1:
        raise FitImageError("Single-role FIT needs one address cell")
    _require_property_contract(document.require_node("/images"), set(), "FIT images")
    configurations = document.require_node("/configurations")
    _require_property_contract(configurations, {"default"}, "FIT configurations")
    configuration = document.require_node(config_path)
    _require_property_contract(configuration, {"description", role}, "FIT configuration")
    if configurations.property("default") != b"def-conf\0" or configuration.property(role) != role.encode() + b"\0":
        raise FitImageError("Single-role FIT configuration reference differs")
    _ascii_string(document.require_property(config_path, "description"), "FIT configuration description")
    image, _ = _embedded_image(document, document.require_node(image_path), address_cells=1, require_hashes=False)
    if image.image_type != role or image.architecture != "arm":
        raise FitImageError("Single-role FIT image type or architecture differs")
    return image


__all__ = [
    "FitConfigurationEvidence",
    "FitEmbeddedImageEvidence",
    "FitHashEvidence",
    "FitImageError",
    "FitImageEvidence",
    "FitSignatureEvidence",
    "analyze_fit_image",
    "inspect_single_role_fit",
]
