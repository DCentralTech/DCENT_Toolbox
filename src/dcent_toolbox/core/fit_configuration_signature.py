# SPDX-License-Identifier: GPL-3.0-only
"""Verify a SHA-256/RSA-2048 signature over bounded U-Boot FIT regions."""

from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from .flattened_device_tree import FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_NOP, FDT_PROP, FdtDocument


_UNHASHED_DATA_PROPERTIES = {"data", "data-size", "data-position", "data-offset"}


def verify_fit_configuration_signature(
    raw: bytes,
    document: FdtDocument,
    signature_path: str,
    signed_nodes: tuple[str, ...],
    public_key: rsa.RSAPublicKey,
) -> None:
    """Verify parsed regions from the same immutable snapshot using an admitted key.

    The caller supplies the expected signed nodes from its profile and verifies
    the referenced embedded-image hashes separately. U-Boot also signs the
    immediate child delimiters and a prefix of the FDT property-name table.
    """
    if document.string_list(signature_path, "hashed-nodes") != signed_nodes:
        raise ValueError("FIT signature node scope differs from the expected configuration")
    if (document.ascii_string(signature_path, "algo") != "sha256,rsa2048"
            or document.require_node(signature_path).property("padding") is not None
            or public_key.key_size != 2048):
        raise ValueError("FIT configuration requires RSA-2048 with SHA-256 and default padding")
    value = document.require_property(signature_path, "value")
    if len(value) != 256:
        raise ValueError("FIT configuration signature has the wrong length")

    header = document.header
    string_range = document.u32_cells(signature_path, "hashed-strings")
    if len(string_range) != 2 or string_range[0] != 0 or not 0 < string_range[1] <= header.strings_size:
        raise ValueError("FIT configuration signature has an invalid signed string-table range")
    string_size = string_range[1]
    regions = document.structure_regions
    if not regions or regions[-1].end != header.structure_offset + header.structure_size:
        raise ValueError("FIT signature requires complete bounded FDT structure regions")

    signed_paths = set(signed_nodes)
    digest = hashlib.sha256()
    view = memoryview(raw)
    for region in regions:
        selected = region.path in signed_paths
        if region.token == FDT_PROP:
            name, offset = region.property_name, region.property_name_offset
            if not selected or name in _UNHASHED_DATA_PROPERTIES:
                continue
            if name is None or offset is None or offset + len(name) + 1 > string_size:
                raise ValueError("FIT signature leaves a signed property name outside the string-table range")
        elif region.token in (FDT_BEGIN_NODE, FDT_END_NODE):
            parent = region.path.rpartition("/")[0] or "/"
            if not selected and parent not in signed_paths:
                continue
        elif region.token == FDT_NOP and not selected:
            continue
        elif region.token not in (FDT_NOP, FDT_END):
            raise ValueError("FIT signature contains an unsupported FDT region")
        digest.update(view[region.start:region.end])
    digest.update(view[header.strings_offset:header.strings_offset + string_size])
    try:
        public_key.verify(value, digest.digest(), padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    except InvalidSignature as error:
        raise ValueError("FIT configuration signature verification failed") from error
