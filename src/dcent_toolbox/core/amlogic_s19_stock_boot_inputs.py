# SPDX-License-Identifier: GPL-3.0-only
"""Register exact ordinary Amlogic stock release inputs."""

from dataclasses import replace
from dcent_toolbox.core import current_sd_copy as ordinary, zynq_stock_boot_inputs as zynq
from dcent_toolbox.core.am3_bb_merged_stock_boot_inputs import (
    S19_CLASSIC as BB_S19_CLASSIC, S19_PRO as BB_S19_PRO, S19_PRO_SOURCE,
    S19J_PRO_A as BB_S19J_PRO_A, S19J_PRO_A_SOURCE,
)
from dcent_toolbox.core.amlogic_stock_bmu import authenticate_opaque_stock_package
from dcent_toolbox.core.s21_imm_stock import (
    RELEASE_FILENAMES as S21_IMM_RELEASE_FILENAMES, STOCK_INPUT_PROFILE as S21_IMM,
)
from dcent_toolbox.core.zynq_stock_boot_inputs import StockBootProfile, StockMergeMember


def _profile(target, model, parent, member, subtype="AMLCtrl_BHB42XXX"):
    name = target.removeprefix("am3-")
    return StockBootProfile(
        target=target, subtype=subtype, source_bytes=parent.source_bytes, source_sha256=parent.source_sha256,
        release=parent.release, label=f"{model} Amlogic {parent.release}",
        identifier=f"{name.replace('-', '_')}_amlogic", receipt=f"{name.upper()}-AMLOGIC-STOCK-INPUTS.json",
        schema=f"dcentos.{name}-amlogic-selected-stock-inputs/v1", merge=member,
    )


_S19_GENERIC = StockMergeMember(12798976, "fad7e9393b6ead10d88707f21a46500c947f9bb8c1d021c2a8d69be5d9a244fe",
                                "Antminer S19", 30596814)
_S19_88_SPECIFIC = StockMergeMember(12798976, "e19104cade776a4d7c9189e02079f1523289f4878ed299f8d51aed41c0271733",
                                    "Antminer S19", 64995061)

S19_CLASSIC = _profile("am3-s19-classic", "Antminer S19", BB_S19_CLASSIC, _S19_GENERIC)
S19_PRO = _profile(
    "am3-s19pro-aml", "Antminer S19 Pro", BB_S19_PRO,
    StockMergeMember(12798976, _S19_GENERIC.sha256, "Antminer S19 Pro", 48561117),
)
S19_88 = _profile("am3-s19-88", "Antminer S19 (88)", BB_S19_CLASSIC, _S19_88_SPECIFIC, "AMLCtrl_BHB42801")
S19_88_NOPIC = _profile("am3-s19j-88-nopic", "Antminer S19J88NoPic", BB_S19_CLASSIC, _S19_GENERIC)
S19_126_NOPIC = _profile("am3-s19-126", "Antminer S19 (126)", BB_S19_CLASSIC, _S19_GENERIC)
S19J_PRO_PIC = replace(
    _profile(
        "am3-s19jpro-pic", "Antminer S19j Pro PIC", zynq.S19J_PRO_PIC,
        StockMergeMember(12798976, "14c2d8d024295f8a75d199dae2d80159eacc5ed52164af433ec131cf552da915",
                         "Antminer S19j Pro", 54195426), "AMLCtrl_BHB42601",
    ),
    selector="BHB42601", header_firmware_version="",
)
S19J_PRO_A = replace(
    _profile(
        "am3-s19jproa", "Antminer S19j Pro-A", BB_S19J_PRO_A,
        StockMergeMember(12798976, "ba902ac056d5fc0ab3b263926d015b5a2f80aa4b5ac5a71d27b144afa01a462e",
                         "Antminer S19j Pro-A", 54195426), "AMLCtrl_BHB42601_A",
    ),
    selector="BHB42601_A", header_firmware_version="",
)
S19J_PRO_NOPIC = _profile(
    "am3-s19jpro-nopic", "Antminer S19j Pro NoPIC", zynq.S19J_PRO_NOPIC,
    StockMergeMember(12798976, _S19_GENERIC.sha256, "Antminer S19j Pro", 30596814),
)
S19J_PRO_PLUS_NOPIC = _profile(
    "am3-s19jpro-plus-nopic", "Antminer S19j Pro Plus NoPIC", zynq.S19J_PRO_PLUS_NOPIC,
    StockMergeMember(12809216, "ff780864921c201fe096f78e1166b0c2b827159a40506f4614338f34060810c0",
                     "Antminer S19j Pro+", 12592523),
)
S19K_PRO_NOPIC = _profile(
    "am3-s19kpro-nopic", "Antminer S19k Pro NoPIC", zynq.S19K_PRO_BHB56902,
    StockMergeMember(13736960, "3703144bc2b78a27fbdc67d0e88faa18a85e71053539caf89ee44260dd69660b",
                     "Antminer S19k Pro", 16384), "AMLCtrl_BHB56XXX",
)
S19J = StockBootProfile(
    target="am3-s19j", subtype="AMLCtrl_BHB42XXX", source_bytes=12796928,
    source_sha256="93bd31316efa407448b6c3bda7ada261e231cc89cb14956c93b29273adf9642f",
    release="202209051104", label="Antminer S19j Amlogic September 2022", identifier="s19j_amlogic",
    receipt="S19J-AMLOGIC-STOCK-INPUTS.json", schema="dcentos.s19j-amlogic-stock-inputs/v1",
)
S19J_PRO_PLUS_DIRECT = replace(
    S19J_PRO_PLUS_NOPIC, source_bytes=12805120,
    source_sha256="c524f6a97b635e4f9e533893b28e271054321c4856d8375f8bae40fce55b5809",
    release="202302151547", label="Antminer S19j Pro Plus Amlogic February 2023", merge=None,
)
T21 = StockBootProfile(
    target="am3-t21", subtype="AMLCtrl_BHB6870X", source_bytes=46856380,
    source_sha256="d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
    release="20251113", label="T21 Amlogic FR-1.20", identifier="t21_amlogic_fr120",
    receipt="T21-AMLOGIC-FR120-STOCK-INPUTS.json", schema="dcentos.t21-amlogic-fr120-selected-stock-inputs/v1",
    header_firmware_version="20251113", merge=StockMergeMember(
        size_bytes=15938560, sha256="ed36895d79598ef9397daa05c1b70187070a3ef6ed1ab55cc75bce41e639a930",
        board_label="Antminer T21", inner_offset=16384,
    ),
)

PROFILES = {profile.target: profile for profile in
            (S19_CLASSIC, S19_PRO, S19_88, S19_88_NOPIC, S19_126_NOPIC,
             S19J, S19J_PRO_PIC, S19J_PRO_A, S19J_PRO_NOPIC, S19J_PRO_PLUS_NOPIC, S19K_PRO_NOPIC, T21, S21_IMM)}
SIGNED_HEADER_HASHBOARD_PROFILES = (S19J_PRO_PIC, S19J_PRO_A, S21_IMM)
SUPPORTED_TARGETS = tuple(PROFILES)
SOURCE_BY_TARGET = {
    **dict.fromkeys((S19_CLASSIC.target, S19_88.target, S19_88_NOPIC.target, S19_126_NOPIC.target),
                    "Antminer-S19-merge-release-20221227070716.bmu"),
    S19_PRO.target: S19_PRO_SOURCE,
    S19J.target: "Antminer-S19:S19 Pro:S19j:S19j Pro-BHB42XXX-AML-release-202209051104.bmu",
    S19J_PRO_PIC.target: zynq.S19J_PRO_PIC_SOURCE,
    S19J_PRO_A.target: S19J_PRO_A_SOURCE,
    S19J_PRO_NOPIC.target: "Antminer-S19j-Pro-merge-release-20221226125147.bmu",
    S19J_PRO_PLUS_NOPIC.target: "Antminer-S19j-Pro+-merge-release-20230628120953.bmu",
    S19K_PRO_NOPIC.target: "FR-1.28(251010-S19k Pro).bmu",
    T21.target: zynq.T21_SOURCE,
    S21_IMM.target: S21_IMM_RELEASE_FILENAMES[S21_IMM.release],
}
ALTERNATE_SOURCE_BY_TARGET = {S19J_PRO_PLUS_DIRECT.target: "Antminer-S19j Pro+-BHB42XXX-AML-release-202302151547.bmu"}
ALTERNATE_PROFILES = {S19J_PRO_PLUS_DIRECT.target: (S19J_PRO_PLUS_DIRECT,)}
_BITMAIN_ATTACHMENTS = {
    S19J.source_sha256: "https://support.bitmain.com/hc/en-us/article_attachments/21434205070489",
    S19J_PRO_PLUS_DIRECT.source_sha256: "https://support.bitmain.com/hc/en-us/article_attachments/21434207159961",
}
PRODUCT_WITNESSES = {
    S19_88_NOPIC.target: zynq.S19_88_NOPIC,
    S19_126_NOPIC.target: zynq.S19_126_NOPIC,
    S19J_PRO_NOPIC.target: zynq.S19J_PRO_NOPIC,
    S19J_PRO_PLUS_NOPIC.target: zynq.S19J_PRO_PLUS_NOPIC,
    S19K_PRO_NOPIC.target: zynq.S19K_PRO_BHB56902,
}
STOCK_ONLY_MODELS = {
    S19J.target: "Antminer S19J",
    S19_88_NOPIC.target: "Antminer S19J88NoPic",
    S19J_PRO_PIC.target: "Antminer S19j Pro",
    S19J_PRO_NOPIC.target: "Antminer S19j Pro NoPIC",
    S19J_PRO_PLUS_NOPIC.target: "Antminer S19j Pro Plus NoPIC",
    S19K_PRO_NOPIC.target: "Antminer S19k Pro NoPIC",
}


def _authenticate(held, profile):
    receipt, members = authenticate_opaque_stock_package(held, profile)
    if attachment := _BITMAIN_ATTACHMENTS.get(profile.source_sha256):
        receipt["publisher_source"] = attachment
    if profile in SIGNED_HEADER_HASHBOARD_PROFILES:
        receipt["signed_hashboard_identity"] = {
            "hashboard": profile.selector, "source": "signed_bmu_miner_type",
            "subtype": profile.subtype, "physical_hashboard_binding_verified": False,
        }
    witness = PRODUCT_WITNESSES.get(profile.target)
    if profile.merge is not None and witness is not None:
        product, _ = zynq._authenticate(held, witness)
        receipt["signed_zynq_product_lineage"] = {
            "selected_inner_bmu": product["selected_inner_bmu"],
            "bundled_root": product["bundled_root"],
            **product["nopic_variant_evidence"],
        }
    held.check()
    return receipt, members


def process_stock_boot_inputs(target, source, action, directory=None):
    profile = PROFILES.get(target)
    ordinary._need(profile is not None, "Choose an exact supported Amlogic stock target")
    profiles = (profile, *ALTERNATE_PROFILES.get(target, ()))
    return zynq._produce(source, directory, action, profiles=profiles, authenticate=_authenticate)
