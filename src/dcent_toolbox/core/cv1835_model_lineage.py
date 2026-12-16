# SPDX-License-Identifier: GPL-3.0-only
"""Exact product identity evidence for signed Cvitek development models."""

from . import cv1835_stock_boot_inputs as cv
from .t21_hashboard_reference import CVITEK_TARGET as T21_REFERENCE_TARGET, WITNESS, model_reference
from .t21_stock_topology import HASHBOARDS as T21_HASHBOARDS
from . import zynq_stock_boot_inputs as zynq


U3_TARGET = "cv1835-u3s21exph"
U3_STOCK_FILENAME = "FR-1.76(260202-U3S21EXPH).bmu"
U3_MODEL_KERNEL = {"bytes": 6754191,
                   "sha256": "70a67f410a4e16ea1fc5e5536d5edc0a648c75be4031d83c0837723c8d8f4d23"}
S19J_XP_DASHED_TARGET = "cv1835-s19jxp-bhb56804-dash"
S19J_XP_DASHED_TAG = "s19j-xp-cv1835-bhb56804-dash"
S19J_XP_DASHED_HASHBOARD = "BHB56804-"

LINEAGE = {
    cv.S21_PLUS_HYDRO.target: {
        "boot_inputs_controller": "cvitek", "boot_kernel_origin": "authenticated_cvitek_stock_fit",
        "product_topology_controller": "cvitek",
        "product_hashboard_selectors": list(cv.S21_PLUS_HYDRO_TOPOLOGY.hashboards),
        "topology_stock_subtype": cv.S21_PLUS_HYDRO.subtype,
        "topology_stock_member_sha256": cv.S21_PLUS_HYDRO.merge.sha256,
        "topology_signed_p3_sha256": "7794cd988adac05b1be17855421b1ceb6eab55fb8f8290a1171ddedd7f235813",
        "topology_sha256": cv.S21_PLUS_HYDRO_TOPOLOGY.sources[0][1],
        "stock_asic": cv.S21_PLUS_HYDRO_TOPOLOGY.asic,
        "chips_per_chain": cv.S21_PLUS_HYDRO_TOPOLOGY.chips_per_chain,
        "address_interval": cv.S21_PLUS_HYDRO_TOPOLOGY.address_interval,
        "declared_chains": 3, "domains_per_chain": 19, "chips_per_domain": 5,
        "exact_cvitek_hashboard_binding_verified": False,
    },
    cv.S19_PRO.target: {
        "boot_inputs_controller": "cvitek", "boot_kernel_origin": "authenticated_cvitek_stock_fit",
        "product_topology_controller": "zynq", "product_hashboard_selectors": ["NBP1901"],
        "topology_stock_subtype": "zynq7007_NBP1901",
        "topology_stock_member_sha256": "d8e47edf04f77fdac3641be3a6a8b94660e2f9a32f509449cbe3972f1701b661",
        "topology_signed_minerfs_sha256": "bccc287eb34921ebce7d5ca6423ab11068993bf57549ac7085421f3183ad446d",
        "topology_sha256": "999f7cc6273e8c78ced7e4f355c553a109285666e54b8e6bf9f124acbd8f5d58",
        "stock_asic": "BM1398P", "chips_per_chain": 114, "address_interval": 2,
        "exact_cvitek_hashboard_binding_verified": False,
    },
    cv.T21.target: {
        "boot_inputs_controller": "cvitek", "boot_kernel_origin": "authenticated_cvitek_stock_fit",
        "product_topology_controller": "cvitek", "product_hashboard_selectors": list(T21_HASHBOARDS),
        "topology_stock_subtype": cv.T21.subtype, "topology_stock_member_sha256": cv.T21.merge.sha256,
        "topology_signed_p3_sha256": "5ebeb62559e18e53e3fa97d66d598238aadfc52615d8900508ac50f4b6a5a69e",
        "stock_asic": "BM1368", "chips_per_chain": 108, "address_interval": 2,
        "stock_psu_family": "APW11A", "stock_pic_type": "PIC1704", "stock_temperature_sensor": "LM75A",
        "exact_cvitek_hashboard_binding_verified": False,
    },
    U3_TARGET: {
        "boot_inputs_controller": "zynq", "boot_kernel_origin": "first_party_cv1835_model_kernel",
        "product_topology_controller": "zynq", "product_hashboard_selectors": ["H1HB70601", "H1HB70602", "H1HB70603"],
        "topology_stock_subtype": zynq.U3S21EXPH.subtype,
        "topology_stock_member_sha256": zynq.U3S21EXPH.source_sha256,
        "topology_signed_minerfs_sha256": "60de9853a34bd8cc7b55993fe1ac5f7c868caf3409ff31eedb3444c01c328f79",
        "topology_sha256": "0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
        "stock_asic": "BM1370", "chips_per_chain": 160, "address_interval": 1,
        "published_original_psu": "APW111721b/c", "exact_cvitek_hashboard_binding_verified": False,
    },
}
LINEAGE[T21_REFERENCE_TARGET] = {
    **LINEAGE[cv.T21.target],
    "reference_hashboard_evidence": model_reference(cv.T21.target),
}
LINEAGE[S19J_XP_DASHED_TARGET] = {
    "boot_inputs_controller": "cvitek", "boot_kernel_origin": "authenticated_cvitek_stock_fit",
    "product_topology_controller": "cvitek",
    "product_hashboard_selectors": list(cv.S19J_XP_TOPOLOGY.selectors),
    "topology_stock_subtype": cv.S19J_XP.subtype,
    "topology_stock_member_sha256": cv.S19J_XP.merge.sha256,
    "topology_signed_p3_sha256": "83610d44a85866ff14a6d4b68073c7e65028b0144a3c6782cb25e2ede75a66d1",
    "topology_sha256": cv.S19J_XP_TOPOLOGY.sources[0][1],
    "stock_asic": cv.S19J_XP_TOPOLOGY.asic,
    "chips_per_chain": cv.S19J_XP_TOPOLOGY.chips_per_chain,
    "address_interval": cv.S19J_XP_TOPOLOGY.address_interval,
    "declared_chains": 3, "stock_psu_family": "APW17",
    "reference_hashboard_evidence": {
        "hashboard": S19J_XP_DASHED_HASHBOARD,
        "stock_topology_hashboard": "BHB56804",
        "publisher_controller_listing": "https://academy.braiins.com/braiins-os/technical-resources",
        "braiins_26_10_arm_elf_sha256": "554514df963dacb04bdd895bab7d9918efe0763d6f027e57feab06651012b075",
        "braiins_profile_constructor_call_va": "0xc12924",
        "braiins_profile_selectors": ["BHB56804", S19J_XP_DASHED_HASHBOARD],
        "vnish_descriptor_sha256": "4e065ebd7605fbeb88a3aa04f6124ed9230eed40d48409de33685854f8b7a1f4",
        "vnish_descriptor_fields_that_differ": ["btm_model"],
        "physical_hashboard_binding_verified": False,
    },
    "exact_cvitek_hashboard_binding_verified": False,
}


def model_witness(target):
    if target == T21_REFERENCE_TARGET:
        return WITNESS
    if target == S19J_XP_DASHED_TARGET:
        return f"reference_hashboard={S19J_XP_DASHED_HASHBOARD}\n".encode()
    return ("product_stock_hashboards=" + ",".join(LINEAGE[target]["product_hashboard_selectors"]) + "\n").encode()
