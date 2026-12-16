# SPDX-License-Identifier: GPL-3.0-only
"""Exact held S21+ and S21 XP Immersion Amlogic stock recovery inputs."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.bmu.amlsecu_boot import inspect_amlsecu_boot_layout
from dcent_toolbox.bmu.parser import SINGLE_BMU_HEADER_LEN
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.amlogic_stock_bmu import verify_rooted_amlogic_bmu
from dcent_toolbox.core.held_s21_plus_generation_bmu_evidence import HeldSingleBmuPin, S21_PLUS_GENERATION_PROFILES


@dataclass(frozen=True)
class HeldStockProfile:
    target: str
    release: str
    subtype: str
    receipt_schema: str
    pin: HeldSingleBmuPin

    @property
    def release_filename(self) -> str:
        return self.pin.relative_path


S21_PLUS_PROFILE = HeldStockProfile(
    target="amlogic-s21plus",
    release="20250422",
    subtype="AMLCtrl_A3HB70XXX",
    receipt_schema="dcentos.s21-plus-amlogic-stock-recovery-artifact/v1",
    pin=next(profile for profile in S21_PLUS_GENERATION_PROFILES if profile.profile_id == "held-fr-s21-plus"),
)
S21_XP_IMM_PROFILE = HeldStockProfile(
    target="amlogic-s21xpimm",
    release="20251031",
    subtype="AMLCtrl_M1HB70601",
    receipt_schema="dcentos.s21-xp-immersion-amlogic-stock-recovery-artifact/v1",
    pin=HeldSingleBmuPin(
        profile_id="held-fr-s21-xp-immersion",
        relative_path="FR-1.38(251031-S21XP-Imm).bmu",
        marketing_model_label="Antminer S21 XP Immersion",
        size_bytes=16_749_568,
        sha256="861bb50fab4e36c81c0fe4d3fdea671da5d2653604cf61a170b5e444f3d552a0",
        header_miner_type_hash=0x54344A43AA187DDB,
        component_size_bytes=16_747_008,
        component_sha256="12d5bddcd8b8641b60fa1b0f2edb222cdc71a413a9f669ec7e1438f2b1c1a668",
    ),
)
STOCK_PROFILES = {profile.target: profile for profile in (S21_PLUS_PROFILE, S21_XP_IMM_PROFILE)}


def inspect_held_stock(held, profile: HeldStockProfile):
    """Verify stock package bytes and signatures through an already held file."""
    pin = profile.pin
    model = pin.marketing_model_label
    ordinary._need((held.size, held.sha) == (pin.size_bytes, pin.sha256),
                   f"Exact held {model} stock release bytes required")
    raw = b"".join(held.chunks())
    ordinary._need(sha256(raw).hexdigest() == held.sha, "Stock source readback differed")

    header = BmuSingleHeader.from_bytes(raw[:SINGLE_BMU_HEADER_LEN])
    ordinary._need((header.firmware_version, header.miner_type_hash) == (profile.release, pin.header_miner_type_hash),
                   f"{model} stock dispatch hash or release differs")
    ordinary._need(len(header.files) == 1, f"Exact {model} protected datafile expected")
    entry = header.files[0]
    ordinary._need((entry.name, entry.type_id, entry.size) == ("datafile", 9, pin.component_size_bytes),
                   f"Exact {model} protected datafile expected")
    body = raw[entry.data_offset:entry.data_offset + entry.size]
    ordinary._need(sha256(body).hexdigest() == pin.component_sha256, f"{model} datafile differs")
    layout = inspect_amlsecu_boot_layout(body)
    ordinary._need(layout["android_mapping"]["complete"],
                   "Exact Android and AMLSECU role declarations must agree")

    report = verify_rooted_amlogic_bmu(Path(f"/proc/self/fd/{held.fd}"), profile.subtype)
    proof = report.single_bmu
    ordinary._need(proof is not None and proof.file_size == held.size and proof.size_check_ok
                   and proof.file_count_check_ok and proof.miner_type_match is True
                   and proof.miner_type_expected_hash == pin.header_miner_type_hash and proof.miner_pem_well_formed
                   and proof.master_signature_verified is True
                   and len(proof.components) == 1 and proof.components[0].signature_verified is True,
                   f"{model} subtype, master and datafile signatures must verify under the embedded key")
    held.check()
    return proof
