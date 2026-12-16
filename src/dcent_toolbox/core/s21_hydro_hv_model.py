# SPDX-License-Identifier: GPL-3.0-only
"""Release and card identities for the two Zynq S21 Hydro HV models."""

from dataclasses import dataclass
from uuid import UUID

from .zynq_stock_boot_inputs import (
    S21_PLUS_HYDRO_HV,
    S21_PLUS_HYDRO_HV_FR123,
    S21_XP_HYDRO_HV,
    StockBootProfile,
)


STATE = "signed_s21_hydro_hv_qemu"
LEGACY_DESCRIPTION = "DCENT_OS U3S21EXPH Zynq QEMU-only signed development FIT"


@dataclass(frozen=True)
class HydroHvModel:
    name: str
    data_uuid: UUID
    kernel_sha256: str
    releases: tuple[StockBootProfile, ...]
    legacy_fit_digests: tuple[str, ...]

    def stock_release(self, source_pin):
        for release in self.releases:
            if source_pin == release.source_pin:
                return release
        raise ValueError("Exact authenticated S21 Hydro HV stock release required")

    def required_description(self, source_pin, fit_sha256):
        release = self.stock_release(source_pin)
        legacy = self.legacy_fit_digests[self.releases.index(release)]
        return LEGACY_DESCRIPTION if fit_sha256 == legacy else fit_description(release)


def fit_description(release: StockBootProfile) -> str:
    return f"DCENT_OS {release.label} development FIT from stock BMU {release.source_sha256}"


# The stock kernel pins and legacy FIT pins come from the authenticated
# FR-1.70, FR-1.135 and FR-1.23 input and Cortex-A9 fixture records.
MODELS = {
    S21_XP_HYDRO_HV.target: HydroHvModel(
        "s21-xp-hydro-hv", UUID("83217502-2026-5000-8000-000000000002"),
        "8f7f6b078f2a6833a4e431bb4bb3a665f3c8c36805e7b5b842799c1d196cbcec",
        (S21_XP_HYDRO_HV,),
        ("8c67d9fbc6a739e285ab8f1a97decd328eab1c9dd9b208929ee4c7683c6b8e84",),
    ),
    S21_PLUS_HYDRO_HV.target: HydroHvModel(
        "s21-plus-hydro-hv", UUID("83217704-2026-5000-8000-000000000002"),
        "74eaec4846f318a68764974a97dfd9e0bc2962a7df97ab70327174be1bcff23f",
        (S21_PLUS_HYDRO_HV, S21_PLUS_HYDRO_HV_FR123),
        (
            "c9e395ec4f9487e798e7aaa879f5f678c95233531e2147bdd3058e8f72efea0b",
            "caf0607340c73ab4282f5c0d748bda448649c5e48968154bfeaa21800a66b958",
        ),
    ),
}
