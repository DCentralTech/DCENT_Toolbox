# SPDX-License-Identifier: GPL-3.0-only
"""Held evidence for the T21 BHB68701- signed management models."""

ZYNQ_TARGET = "t21-xil-bhb68701-dash"
CVITEK_TARGET = "cv1835-t21-bhb68701-dash"
HASHBOARD = "BHB68701-"
STOCK_SELECTOR = "BHB68701"
WITNESS = f"reference_hashboard={HASHBOARD}\nstock_topology_hashboard={STOCK_SELECTOR}\n".encode()
ZYNQ_RUNTIME = {"bytes": 10199529, "sha256": "2a1f08eb421bfeef2418a6cbf08b6f53777685228b6df30f780a6b98f1920573"}


def model_reference(controller_input_target):
    return {
        "hashboard": HASHBOARD,
        "controller_input_target": controller_input_target,
        "stock_topology_hashboard": STOCK_SELECTOR,
        "braiins_26_10_arm_elf_sha256": "554514df963dacb04bdd895bab7d9918efe0763d6f027e57feab06651012b075",
        "braiins_profile_constructor_call_va": "0xc137fc",
        "braiins_profile_selectors": [STOCK_SELECTOR, HASHBOARD, "BHB68703"],
        "vnish_1_2_7_matrix_sha256": "4e065ebd7605fbeb88a3aa04f6124ed9230eed40d48409de33685854f8b7a1f4",
        "vnish_exact_selector": HASHBOARD,
        "vnish_geometry": {"chains": 3, "chips_per_chain": 108, "domains_per_chain": 12},
        "stock_topology_sha256": "4d2b37890f4cad2e15fdae557e7cdfb864f7ee7d8e69526902f4f71088286a3d",
        "physical_hashboard_binding_verified": False,
    }
