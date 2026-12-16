# SPDX-License-Identifier: GPL-3.0-only
"""Exact ePIC Xilinx topology and authenticated S19k Pro controller inputs."""

from copy import deepcopy
from dataclasses import dataclass, field

from .s19kpro_dashed_reference import HASHBOARD as DASHED_HASHBOARD, ZYNQ_TARGET as DASHED_TARGET, model_reference
from .zynq_stock_boot_inputs import S19K_PRO_BHB56902 as CONTROLLER_SOURCE


@dataclass(frozen=True)
class ReferenceProfile:
    hashboard: str
    pid1_sha256: str
    runtime_bytes: int
    runtime_sha256: str
    _evidence: dict = field(hash=False)

    @property
    def target(self) -> str:
        return DASHED_TARGET if self.hashboard == DASHED_HASHBOARD else f"am2-s19kpro-{self.hashboard.lower()}"

    @property
    def label(self) -> str:
        return f"S19k Pro {self.hashboard} development reference"

    @property
    def source_pin(self) -> dict:
        return CONTROLLER_SOURCE.source_pin

    @property
    def pid1(self) -> dict:
        return {"bytes": 464048, "sha256": self.pid1_sha256}

    @property
    def runtime(self) -> dict:
        return {"bytes": self.runtime_bytes, "sha256": self.runtime_sha256}

    @property
    def evidence(self) -> dict:
        return deepcopy(self._evidence)


def _epic_reference(hashboard, epic_selector_offset, cvitek_topology_sha256):
    return {
        "hashboard": hashboard,
        "controller_input_target": CONTROLLER_SOURCE.target,
        "signed_zynq_input_declared_hashboard": CONTROLLER_SOURCE.selector,
        "epic_xilinx_archive_sha256": "b1407a6191b363040093b9372814b671e32151fb9e109322b7c6d7715f38b476",
        "epic_xilinx_miner_sha256": "208ce2994b986f271a54a191e078d23e5b03afd4b608be48feaa70b86f1fc5c6",
        "epic_xilinx_table_sha256": "0c8f8e22eb1c5975aa7e700bbc05cc535ea6048aecd17d729461ed73159c6ae0",
        "epic_xilinx_selector_file_offset": epic_selector_offset,
        "epic_topology_canonical_sha256": "caa9d627805f93b5a50b05e6e2bd935243a1a2ea2792d0577c07aebf8051f521",
        "authenticated_cvitek_topology_sha256": cvitek_topology_sha256,
        "topology": {"processor": "ZYNQ7007", "asic": "BM1366", "chains": 3,
                     "asics_per_chain": 77, "address_interval": 2, "psu_family": "APW12"},
    }


PROFILES = {
    row.target: row for row in (
        ReferenceProfile(
            "BHB56903", "3f21cbf936129a047c4347045ad219f5b7b4b7b600adea7b0cd1ea01d65b32ac",
            10_201_121, "8dec7404a27c3077b94281580291e8d7a720fbf9c63016dd94370625e197cd61",
            _epic_reference("BHB56903", 20215823, "823084a4fdbc5ea554514262acbf242e1236ca74001ca23cf9f3d2d493d0c5df"),
        ),
        ReferenceProfile(
            "BHB56907", "e5c1e5c734f9073ec686d4e16c005aae0bb4e6dda350b8fbbf7379ec9dea7e6b",
            10_201_116, "cb560c3bd65c6322458bfb46e7c63c2308f95af4299cd769392511c1e1f0b3ea",
            _epic_reference("BHB56907", 20218714, "38bb2ab77779c77c583172747ad9d69eea1c806d98357d8262e105e6f836ddec"),
        ),
        ReferenceProfile(
            DASHED_HASHBOARD, "d8c75668972b16d23795ee8b1e823254afab5af4b1d1d55edafdafc54fb3f54d",
            10_199_508, "a8afdb2337f18d51cfb1901a729f4227689864e4e41d2b6be35325c9846bda19",
            model_reference(CONTROLLER_SOURCE.target),
        ),
    )
}
