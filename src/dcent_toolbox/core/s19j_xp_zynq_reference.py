# SPDX-License-Identifier: GPL-3.0-only
"""Evidence for the S19j XP BHB56804- Zynq development model."""

from .zynq_stock_boot_inputs import S19J_XP as STOCK

TARGET = "am2-xil-s19j-xp-bhb56804-dash"
COMMAND = "s19j-xp-zynq-model"
NAME = TARGET.removeprefix("am2-")
STATE = "signed_s19j_xp_bhb56804_dash_zynq_qemu"
HASHBOARD = "BHB56804-"
STOCK_HASHBOARD = "BHB56804"
WITNESS = f"reference_hashboard={HASHBOARD}\nstock_topology_hashboard={STOCK_HASHBOARD}\n".encode()
KERNEL = {"bytes": 4057256, "sha256": "a4e2eed89c32e57bb867033a5eaec3a87c720183ea2c23b6eea9084f338da517"}
PID1 = {"bytes": 464048, "sha256": "537773aeae0968ac4fbe45eeced4abcdde52554439b931e06ba143ba3fbe30eb"}
DAEMON = {"bytes": 19112604, "sha256": "d5aaac7e46df964b2f71d4beae254192d6d3751502f8679a33d16e257f01da29"}
RUNTIME = {"bytes": 10201023, "sha256": "cb999264e826b5fb55399c08bedf1cab4ec65ac6874ad17070dcab47923b10df"}
STOCK_ROSTER_PIN = "3064e3f0b453bdbddb8b1c0c3ace15ebb3e42b263aef54f3fa35b08b4e1fe0d4"


def model_reference():
    return {
        "hashboard": HASHBOARD,
        "controller_input_target": STOCK.target,
        "stock_topology_hashboard": STOCK_HASHBOARD,
        "stock_topology_sha256": "b98c5cdb35bd8da2916dee167feda52b48719accd777f136ef0f49758d89831b",
        "braiins_26_10_arm_elf_sha256": "554514df963dacb04bdd895bab7d9918efe0763d6f027e57feab06651012b075",
        "braiins_profile_constructor_call_va": "0xc12924",
        "braiins_profile_selectors": [STOCK_HASHBOARD, HASHBOARD],
        "publisher_controller_listing": "https://academy.braiins.com/braiins-os/technical-resources",
        "vnish_descriptor_sha256": "4e065ebd7605fbeb88a3aa04f6124ed9230eed40d48409de33685854f8b7a1f4",
        "vnish_descriptor_fields_that_differ": ["btm_model"],
        "physical_hashboard_binding_verified": False,
    }
