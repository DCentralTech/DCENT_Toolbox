# SPDX-License-Identifier: GPL-3.0-only
"""Held model evidence for the S19k Pro NoPIC BHB56902- development profile."""

HASHBOARD = "BHB56902-"
STOCK_HASHBOARD = "BHB56902"
ZYNQ_TARGET = "am2-s19kpro-bhb56902-dash"
CVITEK_TARGET = "cv1835-s19kpro-nopic-bhb56902-dash"
CVITEK_TAG = "s19k-pro-nopic-cv1835-bhb56902-dash"
WITNESS = f"reference_hashboard={HASHBOARD}\n".encode()


def model_reference(controller_input_target):
    return {
        "hashboard": HASHBOARD,
        "controller_input_target": controller_input_target,
        "stock_topology_hashboard": STOCK_HASHBOARD,
        "stock_topology_sha256": "5d94e70b7f436b9f17e556118b25a5f8893fc01018be9420772081160ddd0529",
        "braiins_26_10_arm_elf_sha256": "554514df963dacb04bdd895bab7d9918efe0763d6f027e57feab06651012b075",
        "braiins_profile_constructor_call_va": "0xc1411c",
        "braiins_profile_selectors": [STOCK_HASHBOARD, HASHBOARD, "BHB56903", "BHB56907"],
        "vnish_1_2_7_matrix_sha256": "4e065ebd7605fbeb88a3aa04f6124ed9230eed40d48409de33685854f8b7a1f4",
        "vnish_exact_selector": HASHBOARD,
        "vnish_geometry": {"chains": 3, "chips_per_chain": 77, "domains_per_chain": 11},
        "epic_xilinx_stock_hashboard_witness": {
            "hashboard": STOCK_HASHBOARD,
            "miner_sha256": "208ce2994b986f271a54a191e078d23e5b03afd4b608be48feaa70b86f1fc5c6",
            "topology_record_sha256": "caa9d627805f93b5a50b05e6e2bd935243a1a2ea2792d0577c07aebf8051f521",
        },
        "physical_hashboard_binding_verified": False,
    }
