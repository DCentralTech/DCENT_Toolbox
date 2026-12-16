# SPDX-License-Identifier: GPL-3.0-only
"""Validate the held Bitmain S21 Immersion BMU for ordinary-file custody."""

from hashlib import sha256
from pathlib import Path

from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.bmu.amlsecu_boot import inspect_amlsecu_boot_layout
from dcent_toolbox.bmu.parser import SINGLE_BMU_HEADER_LEN
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.amlogic_stock_bmu import verify_rooted_amlogic_bmu
from dcent_toolbox.core.zynq_stock_boot_inputs import StockBootProfile


TARGET = "amlogic-s21imm"
RELEASE = "20240806"
RELEASE_FILENAMES = {RELEASE: "Antminer-S21Imm-AML-release-202408061155.bmu"}
HASHBOARD = "IHB68601"
SUBTYPE = f"AMLCtrl_{HASHBOARD}"
_ARTIFACT_BYTES = 15_115_264
_ARTIFACT_SHA256 = "ed69008ff01c5668374e38f0f607ca5e04a16fa8eb61bc840b04fbf1e35117ce"
_MINER_TYPE_HASH = 0x654F3A027F1C9D23
_COMPONENT_BYTES = 15_112_704
_COMPONENT_SHA256 = "9de7c9741ea1dca828e0ca711441d2e1857758e5fb46fa22cac4d53e66abb78e"
STOCK_INPUT_PROFILE = StockBootProfile(
    target=TARGET, subtype=SUBTYPE, source_bytes=_ARTIFACT_BYTES, source_sha256=_ARTIFACT_SHA256,
    release=RELEASE, label="S21 Immersion Amlogic August 2024", identifier="s21_immersion_amlogic_20240806",
    receipt="S21-IMMERSION-AMLOGIC-20240806-STOCK-INPUTS.json",
    schema="dcentos.s21-immersion-amlogic-20240806-offline-authenticated-stock-inputs/v1",
    selector=HASHBOARD, header_firmware_version=RELEASE,
)


def inspect_held_s21_imm_stock(held):
    """Verify exact stock bytes and signatures through an already held file."""
    ordinary._need((held.size, held.sha) == (_ARTIFACT_BYTES, _ARTIFACT_SHA256),
                   "Exact catalog-matched S21 Immersion stock release bytes required")
    raw = b"".join(held.chunks())
    ordinary._need(sha256(raw).hexdigest() == held.sha, "Stock source readback differed")

    header = BmuSingleHeader.from_bytes(raw[:SINGLE_BMU_HEADER_LEN])
    ordinary._need((header.firmware_version, header.miner_type_hash) == (RELEASE, _MINER_TYPE_HASH),
                   "S21 Immersion controller subtype or release differs")
    ordinary._need(len(header.files) == 1, "Exact S21 Immersion protected datafile expected")
    entry = header.files[0]
    ordinary._need((entry.name, entry.type_id, entry.size) == ("datafile", 9, _COMPONENT_BYTES),
                   "Exact S21 Immersion protected datafile expected")
    body = raw[entry.data_offset:entry.data_offset + entry.size]
    ordinary._need(sha256(body).hexdigest() == _COMPONENT_SHA256, "S21 Immersion datafile differs")
    layout = inspect_amlsecu_boot_layout(body)
    ordinary._need(layout["android_mapping"]["complete"],
                   "Exact Android and AMLSECU role declarations must agree")

    report = verify_rooted_amlogic_bmu(Path(f"/proc/self/fd/{held.fd}"), SUBTYPE)
    proof = report.single_bmu
    ordinary._need(proof is not None and proof.file_size == held.size and proof.size_check_ok
                   and proof.file_count_check_ok and proof.miner_type_match is True
                   and proof.miner_type_expected_hash == _MINER_TYPE_HASH and proof.miner_pem_well_formed
                   and proof.master_signature_verified is True
                   and len(proof.components) == 1 and proof.components[0].signature_verified is True,
                   "S21 Immersion subtype, master and datafile signatures must verify under the embedded key")
    held.check()
    return proof
