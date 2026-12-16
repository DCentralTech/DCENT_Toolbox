# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact held and hostile regressions for the immutable U-Boot FIT verifier."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

import dcent_toolbox.core.fit_image as fit_image
from dcent_toolbox.core.fit_image import FitImageError, analyze_fit_image
from dcent_toolbox.core.flattened_device_tree import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_MAGIC,
    FDT_PROP,
)


ROOT = Path(__file__).resolve().parents[3]


def _held_ramboot(root: Path) -> Path | None:
    """Resolve a held ``ramboot.itb`` corpus fixture, or ``None`` when the
    retained extraction is absent from this checkout. The caller skips with an
    explicit reason instead of erroring during collection, so the
    exact-identity assertions stay armed for checkouts that hold the corpus."""
    if not root.is_dir():
        return None
    return next(root.rglob("ramboot.itb"), None)


HELD = (
    (
        _held_ramboot(
            ROOT
            / "research/extractions/antminer-stock/s19j-xp/stock-20231117"
        ),
        4_666_862,
        "e84d5f8077c5d230363473b212a4475b7e24b0549a0dc878193747094a49d2d5",
        1_700_208_736,
        4_586_471,
        "12e57481411060db6bcce70b834e156d25463551ff51070f95c29c4368f45e36",
        "f7dbc5ff10bff49b858120e596862edb990e80cc89cf8ea5656197ef9e5f7116",
    ),
    (
        _held_ramboot(
            ROOT
            / "research/extractions/antminer-stock/s19jpro-plus/unknown-aml"
        ),
        4_666_458,
        "5f860b9394ac2dd388692b2933b6dc101b342af7d69fada8e2b212e28f3ce69a",
        1_676_448_403,
        4_586_065,
        "3edad968e61b850b962d37ef9a7f3f1d51670ea76a28295128977393831e636c",
        "c5eff1543a016d9680e5038167f477f8fce538fad6451255902879b6d9250b7f",
    ),
    (
        _held_ramboot(
            ROOT
            / "research/extractions/antminer-stock/s19kpro/stock-20231115"
        ),
        4_666_990,
        "931307d04c2c99e8215c502b6b8a19355fc4f7372a34c9e6164a2ccc9f2cfbf7",
        1_700_032_552,
        4_586_600,
        "358aba89641889d87e9cd9aa0db92a389a7156eef7a8e2e2b9008655c861cd57",
        "84a68796db4e37d93d81b4b6ed1e664982313860a9894bd6be3d5e45cea758e9",
    ),
    (
        _held_ramboot(
            ROOT
            / "research/extractions/antminer-stock/s19pro/stock-20230311"
        ),
        4_666_454,
        "6a5c37ac2715b2c999bc9cc834f8481134dcf91f5025c09998a0f9732e7a2a2d",
        1_678_515_739,
        4_586_064,
        "6a4244504b474c438415286f5623ef433dfa2282a8aacf1f361ce8c369929fc9",
        "9642676cedc0248bb05c9c04a87579ab180cd8b24127928b9e945ff61e35c723",
    ),
    (
        _held_ramboot(
            ROOT
            / "research/extractions/antminer-stock/s19xp/stock-20221031"
        ),
        4_666_458,
        "1af2ebdc4cd8823a9406b4dd31df34b72009d0afe2162880d2f62042e7690df4",
        1_667_215_116,
        4_586_066,
        "8cffa01dd7ce86da3d2c1f3e283156a93861f71d8e8d43fb7c251ca875b5d402",
        "45de7e5b714f26b717651046b71289a17dd72730334d2a8d794124d3a52b50b2",
    ),
)

PROPERTY_NAMES = (
    "timestamp",
    "description",
    "#address-cells",
    "default",
    "data",
    "type",
    "arch",
    "os",
    "compression",
    "load",
    "entry",
    "value",
    "algo",
    "kernel",
    "ramdisk",
    "fdt",
    "hashed-strings",
    "hashed-nodes",
    "signer-version",
    "signer-name",
    "key-name-hint",
    "sign-images",
    "data-position",
)


def _align4(data: bytes) -> bytes:
    return data + bytes((-len(data)) % 4)


def _begin(name: str) -> bytes:
    return struct.pack(">I", FDT_BEGIN_NODE) + _align4(name.encode("ascii") + b"\x00")


def _property(offsets: dict[str, int], name: str, value: bytes) -> bytes:
    return struct.pack(">III", FDT_PROP, len(value), offsets[name]) + _align4(value)


def _node(
    offsets: dict[str, int],
    name: str,
    properties: tuple[tuple[str, bytes], ...],
    children: tuple[bytes, ...] = (),
) -> bytes:
    return b"".join(
        (
            _begin(name),
            *(_property(offsets, key, value) for key, value in properties),
            *children,
            struct.pack(">I", FDT_END_NODE),
        )
    )


def _synthetic_fit(
    *,
    hash_algorithm: str = "sha256",
    signature_algorithm: str = "sha256,rsa2048",
    signature_size: int = 256,
    signature_timestamp: int = 1_700_000_000,
    hashed_nodes: tuple[str, ...] | None = None,
    sign_images: tuple[str, ...] = ("kernel", "ramdisk", "fdt"),
    hashed_strings: tuple[int, int] | None = None,
    kernel_reference: str = "kernel@1",
    default_configuration: str | None = "config@one",
    include_hash: bool = True,
    include_signature: bool = True,
    external_data: bool = False,
    root_address_cells: int = 2,
    image_address_cells: int = 2,
    unreferenced_image: bool = False,
    fdt_architecture: str = "arm64",
) -> bytes:
    strings = b""
    offsets: dict[str, int] = {}
    for name in PROPERTY_NAMES:
        offsets[name] = len(strings)
        strings += name.encode("ascii") + b"\x00"
    timestamp = 1_700_000_000
    image_specs = [
        ("kernel@1", "kernel", b"KERNEL_PAYLOAD", "gzip"),
        ("ramdisk@1", "ramdisk", b"ramdisk", "gzip"),
        ("fdt@one", "flat_dt", b"device-tree", "none"),
    ]
    if unreferenced_image:
        image_specs.append(("fdt@orphan", "flat_dt", b"orphan-tree", "none"))
    image_nodes = []
    for name, image_type, data, compression in image_specs:
        properties = [
            ("description", f"synthetic {image_type}".encode("ascii") + b"\x00"),
            ("data", data),
            ("type", image_type.encode("ascii") + b"\x00"),
            (
                "arch",
                (
                    fdt_architecture if image_type == "flat_dt" else "arm64"
                ).encode("ascii")
                + b"\x00",
            ),
            ("compression", compression.encode("ascii") + b"\x00"),
        ]
        if image_type != "flat_dt":
            address_format = ">I" if image_address_cells == 1 else ">Q"
            properties.extend(
                (
                    ("os", b"linux\x00"),
                    ("load", struct.pack(address_format, 0x0008_0000)),
                    ("entry", struct.pack(address_format, 0x0008_0000)),
                )
            )
        if external_data and name == "kernel@1":
            properties.append(("data-position", struct.pack(">I", 4096)))
        hash_nodes = ()
        if include_hash:
            hash_nodes = (
                _node(
                    offsets,
                    "hash@1",
                    (
                        ("value", hashlib.sha256(data).digest()),
                        ("algo", hash_algorithm.encode("ascii") + b"\x00"),
                    ),
                ),
            )
        image_nodes.append(_node(offsets, name, tuple(properties), hash_nodes))

    config_path = "/configurations/config@one"
    expected_hashed_nodes = (
        "/",
        config_path,
        "/images/kernel@1",
        "/images/kernel@1/hash@1",
        "/images/ramdisk@1",
        "/images/ramdisk@1/hash@1",
        "/images/fdt@one",
        "/images/fdt@one/hash@1",
    )
    selected_hashed_nodes = hashed_nodes or expected_hashed_nodes
    selected_hashed_strings = hashed_strings or (0, len(strings))
    signature_nodes = ()
    if include_signature:
        signature_nodes = (
            _node(
                offsets,
                "signature@1",
                (
                    ("hashed-strings", struct.pack(">II", *selected_hashed_strings)),
                    (
                        "hashed-nodes",
                        b"".join(path.encode("ascii") + b"\x00" for path in selected_hashed_nodes),
                    ),
                    ("timestamp", struct.pack(">I", signature_timestamp)),
                    ("signer-version", b"synthetic-mkimage\x00"),
                    ("signer-name", b"mkimage\x00"),
                    ("value", b"S" * signature_size),
                    ("algo", signature_algorithm.encode("ascii") + b"\x00"),
                    ("key-name-hint", b"test-key\x00"),
                    (
                        "sign-images",
                        b"".join(name.encode("ascii") + b"\x00" for name in sign_images),
                    ),
                ),
            ),
        )
    config = _node(
        offsets,
        "config@one",
        (
            ("description", b"synthetic configuration\x00"),
            ("kernel", kernel_reference.encode("ascii") + b"\x00"),
            ("ramdisk", b"ramdisk@1\x00"),
            ("fdt", b"fdt@one\x00"),
        ),
        signature_nodes,
    )
    configurations_properties = ()
    if default_configuration is not None:
        configurations_properties = (
            ("default", default_configuration.encode("ascii") + b"\x00"),
        )
    root = _node(
        offsets,
        "",
        (
            ("timestamp", struct.pack(">I", timestamp)),
            ("description", b"synthetic FIT\x00"),
            ("#address-cells", struct.pack(">I", root_address_cells)),
        ),
        (
            _node(offsets, "images", (), tuple(image_nodes)),
            _node(offsets, "configurations", configurations_properties, (config,)),
        ),
    )
    structure = root + struct.pack(">I", FDT_END)
    reserve_offset = 40
    reserve = bytes(16)
    structure_offset = reserve_offset + len(reserve)
    strings_offset = structure_offset + len(structure)
    total_size = strings_offset + len(strings)
    return b"".join(
        (
            struct.pack(
                ">10I",
                FDT_MAGIC,
                total_size,
                structure_offset,
                strings_offset,
                reserve_offset,
                17,
                16,
                0,
                len(strings),
                len(structure),
            ),
            reserve,
            structure,
            strings,
        )
    )


@pytest.mark.parametrize(
    "path,size,sha256,timestamp,kernel_size,kernel_sha256,ramdisk_sha256",
    HELD,
)
def test_exact_held_fit_identity_hashes_references_and_signature_boundary(
    path: Path | None,
    size: int,
    sha256: str,
    timestamp: int,
    kernel_size: int,
    kernel_sha256: str,
    ramdisk_sha256: str,
) -> None:
    if path is None:
        pytest.skip(
            "held corpus fixture missing: research/extractions/"
            "antminer-stock/**/ramboot.itb (retained extraction absent "
            "from this checkout)"
        )
    raw = path.read_bytes()

    assert len(raw) == size
    assert hashlib.sha256(raw).hexdigest() == sha256
    evidence = analyze_fit_image(raw)

    assert (evidence.image_size, evidence.image_sha256) == (size, sha256)
    assert evidence.format == "u-boot-fit"
    assert (evidence.fdt_version, evidence.fdt_last_compatible_version) == (17, 16)
    assert evidence.description == "Various kernels, ramdisks and FDT blobs"
    assert evidence.timestamp == timestamp
    assert evidence.address_cells == 2
    assert evidence.default_configuration is None
    assert evidence.embedded_image_count == 6
    assert evidence.embedded_hash_count == 6
    assert evidence.embedded_hash_verified_count == 6
    assert evidence.configuration_count == 4
    assert evidence.signature_present_count == 4
    assert evidence.signature_declared_scope_coherent_count == 4
    assert evidence.signature_cryptographically_verified_count == 0
    kernel = evidence.embedded_images[0]
    assert (kernel.name, kernel.image_type) == ("kernel@1", "kernel")
    assert (kernel.data_size, kernel.data_sha256) == (kernel_size, kernel_sha256)
    assert kernel.load_address_hex == "0x0000000100080000"
    assert kernel.entry_address_hex == "0x0000000100080000"
    assert [item.data_size for item in evidence.embedded_images[1:]] == [
        60,
        17_783,
        17_895,
        17_891,
        17_891,
    ]
    assert [item.data_sha256 for item in evidence.embedded_images[1:]] == [
        ramdisk_sha256,
        "5a111346300cf5e2b68a63136ed791f83b76288166117ca8a791e1b47fa6773c",
        "5b62a37db90b81a6d6cfac00d9ae515e5024b54d82330cb5b264b54f020659d2",
        "be2fcfae65e62ee2d978cd64d13d0dd4142e035f0279fc05971c432cc2f2a9ad",
        "8af3a7783bdb566dc982f77e9d2b38be514e34c157f8a54979cabcd954fbf460",
    ]
    for configuration in evidence.configurations:
        assert configuration.kernel == "kernel@1"
        assert configuration.ramdisk == "ramdisk@1"
        assert configuration.fdt.replace("fdt@", "config@") == configuration.name
        signature = configuration.signatures[0]
        assert signature.algorithm == "sha256,rsa2048"
        assert signature.signature_size == 256
        assert signature.key_name_hint == "test_reeos"
        assert signature.declared_scope_coherent is True
        assert signature.cryptographically_verified is False
        assert signature.trust_anchor_admitted is False
        assert signature.status.endswith("no-admitted-public-key")
    assert evidence.embedded_hash_integrity_verified is True
    assert evidence.authenticated is False
    assert evidence.trust_anchor_admitted is False
    assert evidence.signature_cryptographically_verified is False
    assert evidence.external_data_supported is False
    assert evidence.decompression_performed is False
    assert evidence.boot_selection_authority is False
    assert evidence.extraction_authority is False
    assert evidence.materialization_authority is False
    assert evidence.install_authority is False
    assert evidence.runtime_authority is False
    assert evidence.write_authority is False
    assert evidence.device_io is False


def test_synthetic_fit_verifies_deterministically_without_authenticating() -> None:
    raw = _synthetic_fit()

    evidence = analyze_fit_image(raw)

    assert evidence.to_dict() == analyze_fit_image(raw).to_dict()
    assert evidence.default_configuration == "config@one"
    assert evidence.embedded_hash_verified_count == 3
    assert evidence.signature_declared_scope_coherent_count == 1
    assert evidence.signature_cryptographically_verified_count == 0
    assert evidence.authenticated is False


@pytest.mark.parametrize("bad", [bytearray(b"FIT"), memoryview(b"FIT"), "FIT"])
def test_refuses_mutable_or_non_bytes_input(bad: object) -> None:
    with pytest.raises(FitImageError, match="immutable bytes"):
        analyze_fit_image(bad)  # type: ignore[arg-type]


def test_refuses_size_bound_and_plain_dtb_negative_control(monkeypatch) -> None:
    monkeypatch.setattr(fit_image, "MAX_FIT_BYTES", 100)
    with pytest.raises(FitImageError, match="analysis bound"):
        analyze_fit_image(_synthetic_fit())

    plain_path = (
        ROOT
        / "research/extractions/antminer-stock/s19pro/stock-20200601"
        / "devicetree.dtb"
    )
    if not plain_path.is_file():
        pytest.skip(
            "held corpus fixture missing: research/extractions/"
            "antminer-stock/s19pro/stock-20200601/devicetree.dtb"
        )
    plain = plain_path.read_bytes()
    assert len(plain) == 8_014
    assert hashlib.sha256(plain).hexdigest() == (
        "47e56969ce80ae9b1374aea555bf49d3c47637c6207ee33d70a20e7f214e45c0"
    )
    monkeypatch.setattr(fit_image, "MAX_FIT_BYTES", 8 * 1024 * 1024)
    with pytest.raises(FitImageError, match="required FDT node is absent: /images"):
        analyze_fit_image(plain)


def test_refuses_image_data_or_hash_drift() -> None:
    raw = _synthetic_fit()
    bad_data = raw.replace(b"KERNEL_PAYLOAD", b"kERNEL_PAYLOAD", 1)
    with pytest.raises(FitImageError, match="SHA256 mismatch"):
        analyze_fit_image(bad_data)

    digest = hashlib.sha256(b"KERNEL_PAYLOAD").digest()
    bad_hash = raw.replace(digest, bytes([digest[0] ^ 1]) + digest[1:], 1)
    with pytest.raises(FitImageError, match="SHA256 mismatch"):
        analyze_fit_image(bad_hash)


@pytest.mark.parametrize(
    "kwargs,message",
    (
        ({"hash_algorithm": "sha512"}, "unsupported FIT hash algorithm"),
        ({"include_hash": False}, "no bounded hash-node set"),
        ({"external_data": True}, "property contract is unsupported"),
        (
            {"root_address_cells": 2, "image_address_cells": 1},
            "width disagrees with FIT #address-cells",
        ),
    ),
)
def test_refuses_unverified_or_external_image_forms(kwargs: dict, message: str) -> None:
    with pytest.raises(FitImageError, match=message):
        analyze_fit_image(_synthetic_fit(**kwargs))


@pytest.mark.parametrize(
    "kwargs,message",
    (
        ({"kernel_reference": "missing@"}, "references an unknown kernel image"),
        ({"default_configuration": "missing@one"}, "default references an unknown"),
        ({"include_signature": False}, "no bounded signature-node set"),
        ({"unreferenced_image": True}, "image outside all configurations"),
        ({"fdt_architecture": "arm"}, "mixed image architectures"),
    ),
)
def test_refuses_missing_or_unknown_configuration_references(
    kwargs: dict, message: str
) -> None:
    with pytest.raises(FitImageError, match=message):
        analyze_fit_image(_synthetic_fit(**kwargs))


@pytest.mark.parametrize(
    "kwargs,message",
    (
        ({"signature_algorithm": "sha256,rsa1024"}, "unsupported FIT signature"),
        ({"signature_size": 255}, "wrong size"),
        ({"signature_timestamp": 1_700_000_001}, "timestamp disagrees"),
        ({"sign_images": ("kernel", "fdt")}, "does not cover"),
        ({"hashed_strings": (1, 1)}, "hashed-strings range is invalid"),
        ({"hashed_strings": (0, 0)}, "hashed-strings range is invalid"),
        (
            {
                "hashed_nodes": (
                    "/",
                    "/configurations/config@one",
                    "/images/kernel@1",
                    "/images/kernel@1/hash@1",
                )
            },
            "hashed-nodes scope does not match",
        ),
    ),
)
def test_refuses_signature_algorithm_size_timestamp_or_scope_drift(
    kwargs: dict, message: str
) -> None:
    with pytest.raises(FitImageError, match=message):
        analyze_fit_image(_synthetic_fit(**kwargs))


def test_public_api_exposes_no_boot_extract_materialize_install_or_write_surface() -> None:
    public = set(fit_image.__all__)

    assert public == {
        "FitConfigurationEvidence",
        "FitEmbeddedImageEvidence",
        "FitHashEvidence",
        "FitImageError",
        "FitImageEvidence",
        "FitSignatureEvidence",
        "analyze_fit_image",
        "inspect_single_role_fit",
    }
    assert not any(
        token in name.lower()
        for name in public
        for token in (
            "boot",
            "extract",
            "materialize",
            "install",
            "device",
            "write",
        )
    )
