# SPDX-License-Identifier: GPL-3.0-only
"""Validate the held Bitmain S21++ BMU for an ordinary-file recovery copy."""
from hashlib import sha256
from pathlib import Path

from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.bmu.amlsecu_boot import inspect_amlsecu_boot_layout
from dcent_toolbox.bmu.identity import identity_for_header_hash
from dcent_toolbox.bmu.parser import SINGLE_BMU_HEADER_LEN
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.amlogic_stock_bmu import verify_rooted_amlogic_bmu
from dcent_toolbox.core.held_s21_plus_generation_bmu_evidence import S21_PLUS_GENERATION_PROFILES


TARGET = "amlogic-s21plusplus"
RELEASE = "20260630"
_PIN = next(profile for profile in S21_PLUS_GENERATION_PROFILES if profile.profile_id == "held-fr-s21-plus-plus")
RELEASE_FILENAMES = {RELEASE: _PIN.relative_path}
SUBTYPE = "AMLCtrl_A3HB707XX"


def inspect_held_s21_plus_plus_stock(held):
    """Verify an already-held file without transforming or exporting its sealed payload."""
    ordinary._need((held.size, held.sha) == (_PIN.size_bytes, _PIN.sha256),
                   "Exact catalog-matched S21++ stock release bytes required")
    raw = b"".join(held.chunks())
    ordinary._need(sha256(raw).hexdigest() == held.sha, "Stock source readback differed")
    header = BmuSingleHeader.from_bytes(raw[:SINGLE_BMU_HEADER_LEN])
    identity = identity_for_header_hash(header.miner_type_hash)
    ordinary._need(header.firmware_version == RELEASE and header.miner_type_hash == _PIN.header_miner_type_hash
                   and identity is not None and identity.identity == SUBTYPE and identity.artifact_sha256 == held.sha,
                   "S21++ controller subtype or release differs")
    ordinary._need(len(header.files) == 1, "Exact S21++ protected datafile expected")
    entry = header.files[0]
    ordinary._need((entry.name, entry.type_id, entry.size) == ("datafile", 9, _PIN.component_size_bytes),
                   "Exact S21++ protected datafile expected")
    body = raw[entry.data_offset:entry.data_offset + entry.size]
    ordinary._need(sha256(body).hexdigest() == _PIN.component_sha256, "S21++ datafile differs")
    layout = inspect_amlsecu_boot_layout(body)
    ordinary._need(layout["android_mapping"]["complete"], "Exact Android and AMLSECU role declarations must agree")

    report = verify_rooted_amlogic_bmu(Path(f"/proc/self/fd/{held.fd}"), SUBTYPE)
    proof = report.single_bmu
    ordinary._need(proof is not None and proof.file_size == held.size and proof.size_check_ok
                   and proof.file_count_check_ok and proof.miner_type_match is True
                   and proof.miner_pem_well_formed and proof.master_signature_verified is True
                   and len(proof.components) == 1 and proof.components[0].signature_verified is True,
                   "S21++ master and datafile signatures must verify under the embedded key")
    held.check()
    return proof
