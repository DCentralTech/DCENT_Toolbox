# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Board catalog — one reconciled source of board truth.

Before this module, "what board is ``am2-s19jpro-zynq``, which family/ASIC/
control-board does it belong to" was answered by ~6 hand-maintained tables that
could silently disagree: ``iter_install_support_facts`` (board_target↔family,
but **no ASIC**), ``antminer_roadmap`` (the only board_target↔ASIC join, at
generation granularity), ``BITAXE_DCENTOS_ESP_TARGETS`` (ESP targets↔ASIC),
plus family sets scattered in ``preflight``, ``verifier`` and
``firmware_validator``. Adding one SKU meant editing all of them — the
"architecture, not configuration" failure the platform work targets.

:class:`BoardDescriptor` unifies them. The catalog is **ingested**, not
transcribed: :func:`build_board_catalog` *calls* the existing producers
(``build_antminer_roadmap()`` + ``iter_install_support_facts()`` +
``BITAXE_DCENTOS_ESP_TARGETS``) and merges them, so it cannot drift from its
sources by construction. It is purely additive — nothing imports it yet, so
importing it changes no behaviour. Its guarantee is enforced by
``tests/test_board_catalog_consistency.py``, a fail-closed drift gate that
asserts every board_target / board_family / capability referenced anywhere
resolves here.

Provenance rules (no invented data):

* ``board_family`` for an **installable** target is taken verbatim from its
  install fact (the authoritative install classifier). For a
  roadmap/BITAXE-only target it is derived from the target's canonical prefix.
* ``asic_families`` is taken from the roadmap row (generation granularity — a
  target inherits its generation's ASIC set; per-target ASIC disambiguation,
  e.g. amlogic-s21=BM1368 vs amlogic-s21pro=BM1370, is a separate hardening
  step) and from the BITAXE target table.
* ``control_board_families`` / ``representative_models`` / ``generation`` come
  from the roadmap row.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from dcent_toolbox.core import generated_capability as capability_schema


__all__ = [
    "BoardDescriptor",
    "EspBoardVersionDescriptor",
    "build_board_catalog",
    "iter_esp_board_versions",
    "lookup_esp_board_version",
    "iter_boards",
    "lookup_board",
    "lookup_by_model",
    "known_board_targets",
    "known_board_families",
    "resolve_board_family",
    "is_known_board_family",
    "asic_chips_for_target",
    "resolve_asic_for_target",
    "families_for_board_type",
    "board_catalog_dict",
    "AMLOGIC_AXG_CONTROL_BOARD",
    "AMLOGIC_AXG_BOARD_TARGETS",
    "AMLOGIC_S19K_BHB_ALLOWLIST",
    "AMLOGIC_S19K_BHB_REFUSE",
    "is_amlogic_axg_board_target",
    "classify_amlogic_s19k_bhb_sku",
    "BOARD_FAMILY_ALIASES",
    "BOARD_TYPE_TO_FAMILIES",
    "DCENT_OS_DEVICE_FAMILY_VALUES",
    "DCENT_OS_INSTALL_TARGET_STATE_VALUES",
    "device_family_for_board_family",
    "device_family_for_board_target",
    "install_target_state_for_device_family",
    "install_target_state_for_board_family",
    "install_target_state_for_board_target",
]

DCENT_OS_DEVICE_FAMILY_VALUES: tuple[str, ...] = tuple(
    member.value for member in capability_schema.DeviceFamily
)

DCENT_OS_INSTALL_TARGET_STATE_VALUES: tuple[str, ...] = (
    "enabled",
    "disabled_coming_later",
)

_DCENT_OS_INSTALL_ENABLED_DEVICE_FAMILIES: frozenset[str] = frozenset({
    "antminer",
    "esp",
})

_DEVICE_FAMILY_BY_BOARD_FAMILY: dict[str, str] = {
    "am1": "antminer",
    "am2": "antminer",
    "am3-bb": "antminer",
    "amlogic": "antminer",
    "cv1835": "antminer",
    "bcb100": "antminer",
    "esp32-s3": "esp",
    "whatsminer-h616": "whatsminer",
    "avalon-k230": "avalon",
    "avalon-home": "avalon",
    # Canaan Avalon K210 industrial line (A1246/A1246N and the coarse
    # ``avalon-stock`` fallback target). The K210 surface is signpost-only:
    # 0 gauntlet gates qualified, no install method, disabled_coming_later.
    "avalon": "avalon",
    "innosilicon-armv7": "innosilicon",
}


# Canonical board_family for a board_target, derived from the target's prefix.
# Order matters — longer/more-specific prefixes first. Used only for
# roadmap/BITAXE-only targets; installable targets take family from their fact.
_FAMILY_BY_PREFIX: tuple[tuple[str, str], ...] = (
    ("am3-bb-", "am3-bb"),
    ("am1-", "am1"),
    ("am2-", "am2"),
    ("amlogic-", "amlogic"),
    ("cv1835-", "cv1835"),
    ("bcb100-", "bcb100"),
    ("bitaxe-", "esp32-s3"),
    # Third-party ESP32-S3 BitAxe-class vendor families. These board_targets
    # are ESP boards exactly like the "bitaxe-*" ones (same SoC, same firmware
    # images); without these prefixes they resolved to "unknown" and therefore
    # to device_family "unknown", which is wrong for every ESP consumer.
    # Support tier is carried by the ESP board-version row, NOT by this map —
    # family resolution says "what kind of hardware", never "is it proven".
    ("hammer-", "esp32-s3"),
    ("lucky-", "esp32-s3"),
    ("dcent-axe-", "esp32-s3"),
    ("bitforge-", "esp32-s3"),
    ("nerdq", "esp32-s3"),
    ("nerdh", "esp32-s3"),
    ("nerde", "esp32-s3"),
    ("nerda", "esp32-s3"),
    ("nerdo", "esp32-s3"),
    ("nerdnos", "esp32-s3"),
    ("q137", "esp32-s3"),
    ("innosilicon-", "innosilicon-armv7"),
    ("whatsminer-", "whatsminer-h616"),
    # Canaan Avalon K210 industrial targets (avalon-k210-a1246 /
    # avalon-k210-a1246n / the coarse avalon-stock planner fallback). The
    # exact targets have descriptors from the install facts + research rows;
    # this prefix keeps unknown future avalon-* strings on the avalon device
    # family instead of "unknown".
    ("avalon-", "avalon"),
    # Roadmap uses "xil-*" for Xilinx Zynq variants the install facts spell
    # "am2-*"/"amlogic-*"/"cv1835-*"; a Xilinx board is the am2 (Zynq) family.
    ("xil-", "am2"),
    ("future-", "future"),
)

# ── Amlogic-AXG (am3-aml) BHB56xx control-board identity ────────────────────
# The Amlogic Meson AXG (A113-series, likely A113D; ``axg_s400`` derivative,
# ``Platform:0x0811``, ``axg_s400_antminer.dtb``, ``/dev/nand_env`` boot-slot)
# control board family is often labelled Bitmain "BHB56xx" in marketing notes.
# P0 honesty (2026-08-11): do NOT fuse S19k Pro with S21 under that umbrella.
#   * S19k Pro = BM1366 NoPic; exact evidence profiles use BHB56902 (lab unit,
#     slots 1/2/3) or BHB56903 (lab unit, slots 2/3). SKU alone is not identity.
#   * S21 / S21 Pro / S21 XP keep their own amlogic-* board_targets (BM1368 /
#     BM1370) — routes must stay distinct
#   * Refuse BHB68603 (and BHB686*) on the S19k path
# These are am3-aml board-family labels used by the Toolbox evidence planner
# (see ``core.am3aml_install``). They confer no recovery-media or write authority.
# This is an ADDITIVE, read-only view
# over the existing ``amlogic-*`` catalog rows — it declares NO new board rows
# and changes NO classification for non-S19k targets. It is the conservative
# allow-list the fail-closed am3-aml board-ID gate consults: a board_target
# absent from this set is refused.
AMLOGIC_AXG_CONTROL_BOARD: str = "BHB56xx"

AMLOGIC_AXG_BOARD_TARGETS: frozenset[str] = frozenset(
    {
        "amlogic-s19k",
        "amlogic-s19xp",
        "amlogic-s19jxp",
        "amlogic-s21",
        "amlogic-s21pro",
        "amlogic-s21xp",
    }
)

# Exact S19k Pro hashboard / control-board SKUs (BM1366 NoPic). Umbrella
# "BHB56xx" alone is NOT positive identity.
AMLOGIC_S19K_BHB_ALLOWLIST: frozenset[str] = frozenset(
    {
        "BHB56902",
        "BHB56903",
    }
)

AMLOGIC_S19K_BHB_REFUSE: frozenset[str] = frozenset({"BHB68603"})


def is_amlogic_axg_board_target(board_target: str) -> bool:
    """True when ``board_target`` is a supported Amlogic-AXG am3-aml board.

    Conservative allow-list of ``amlogic-*`` targets on the AXG control-board
    family. S19k and S21 remain DISTINCT board_targets (do not equate them).
    A non-amlogic target, an amlogic target outside this set, or an
    empty/unknown string all return ``False`` so the fail-closed am3-aml gate
    refuses to proceed.
    """
    return (board_target or "").strip().lower() in AMLOGIC_AXG_BOARD_TARGETS


def classify_amlogic_s19k_bhb_sku(sku: str) -> dict[str, object]:
    """Allowlist / refuse helper for S19k BHB SKUs (delegates to s19k_honesty)."""

    from dcent_toolbox.core.s19k_honesty import classify_bhb56_sku

    return classify_bhb56_sku(sku)


# Reconciliation aliases: a family label some table uses that is really an
# existing canonical family. ``verifier.DEFAULT_PARTIAL_YIELD_FLOORS`` keys the
# Amlogic (S21/S19j-Pro "am3" generation) floor as "am3-aml"; the install
# classifier calls that family "amlogic". The network detector labels the ESP
# family "esp32-bitaxe" while the install/flash tables call it "esp32-s3". Each
# alias pair is the SAME family under two names.
BOARD_FAMILY_ALIASES: dict[str, str] = {
    "am3-aml": "amlogic",
    "esp32-bitaxe": "esp32-s3",
}

# Coarse, family-level board_target fallbacks that the runtime classifier
# (``preflight._classify_board_target_heuristic``) legitimately emits when it
# can identify the control-board family but not the exact SKU (e.g. a
# BeagleBone board whose model probe is inconclusive). They ARE valid
# board_target strings the system routes on, so the catalog must know them —
# but they are not installable SKUs and carry no ASIC claim (family granularity
# only). Seeded explicitly (family is not derivable from these prefix-less
# strings) and cross-checked against the live classifier by
# ``tests/test_board_catalog_consistency.py::test_classifier_board_targets_resolve``.
_CLASSIFIER_FALLBACK_BOARDS: tuple[tuple[str, str], ...] = (
    ("am3-bb", "am3-bb"),
    ("bcb100", "bcb100"),
    ("bcb100-s19", "bcb100"),
    # Coarse Canaan Avalon family-level target. The installer's
    # stock-canaan product-string mapping resolves an UNMAPPED AvalonMiner
    # product string to this target so the generic avalon evidence-gap
    # signpost matches — never a wrong-model K210 route. It is a family
    # fallback, not an installable SKU: no ASIC/SoC claim attaches to it.
    ("avalon-stock", "avalon"),
)

# Exact board targets emitted by the classifier and referenced by offline
# evidence, but deliberately absent from the install-fact registry.  Keeping
# them in a separate seed makes two properties explicit and independently
# testable:
#
# * hardware identity remains resolvable for diagnostics and analysis; and
# * catalog presence never implies that a persistent install route exists.
#
# Do not move these into ``_CLASSIFIER_FALLBACK_BOARDS`` (they are exact SKU
# identities, not coarse family fallbacks) or into install facts.  Promotion
# requires the typed hardware-enablement policy and an install producer to be
# advanced together.
_NONINSTALLABLE_EVIDENCE_BOARDS: tuple[tuple[str, str], ...] = (
    # These exact identities are operator-visible in the control-board
    # readiness/recovery surfaces but intentionally have no persistent-install
    # fact. AM2 S17 Pro removable-media authority lives on the independent
    # typed external-media facet; catalog presence must not imply NAND writes.
    ("am1-s9i", "am1"),
    ("am1-s9j", "am1"),
    ("am1-s9se", "am1"),
    ("am1-s9k", "am1"),
    ("am1-s9d", "am1"),
    ("am1-t9plus", "am1"),
    ("am1-t15", "am1"),
    ("am2-s17p", "am2"),
    ("am2-xil-t17", "am2"),
    ("am2-xil-s19j", "am2"),
    ("am2-xil-s19xp", "am2"),
    ("am2-xil-t19", "am2"),
    # The signed native T19 and the exact S23e stock/model path are distinct
    # from their corresponding vendor-media or generic controller identities.
    ("am2-t19", "am2"),
    ("am2-s23e-u2h", "am2"),
    # Exact S19+ product/controller identity from the held Bosminer roster and
    # VNish Xilinx NAND package. Catalog visibility is evidence-only: no
    # BoardDesc, DCENT install fact, PIC/PSU route, or runtime is registered.
    ("am2-s19plus", "am2"),
    ("am2-s19j", "am2"),
    # Antminer S19j classic (non-Pro, hashboard BHB42701). Registered BoardDesc
    # row (Gauntlet B5b, 2026-09-02): stock-settled BM1362 identity/geometry
    # (108/chain), Denied/capture-first, deliberately NO install fact, PIC/PSU
    # live contract, or runtime. Distinct from the S19j Pro's "am2-s19j" key.
    ("am2-s19j-classic", "am2"),
    ("s21-hydro-xil", "am2"),
    ("t21-xil", "am2"),
    # Exact held VNish BeagleBone vendor-image identities. These are package
    # evidence/materialization targets only: no DCENT BoardDesc/install fact
    # exists for either target, and catalog presence must not imply one.
    ("am3-bb-s19-88", "am3-bb"),
    ("am3-bb-s19j", "am3-bb"),
    # Exact S19j XP Amlogic operator identity. The persistent writer is still
    # governed by the generated BoardDesc/install-policy matrix; catalog
    # presence exists so classifier/planner surfaces do not collapse it into
    # S19 XP.
    # amlogic-s19jxp is an install-fact target; do not also seed it as
    # non-installable evidence (installable would become True and the
    # noninstallable-evidence contract would fail).
    ("amlogic-s19jproplus", "amlogic"),
    # Exact S19a (BHB28611) and S19j Pro A (BHB42603/31/51) registry
    # ReleaseChannel::Beta work-engine targets (wave-14 support-matrix-gate,
    # 2026-10-15): exact native runtimes exist, but both install routes are
    # denied so neither is an install fact. EXPERIMENTAL skus.conf rows must
    # resolve here for classification/diagnostics (same contract as the
    # am1-s9k seed); per-target ASIC truth is pinned in ``_PER_TARGET_ASIC``.
    ("am2-s19a", "am2"),
    ("am2-s21e-xp-hydro", "am2"),
    ("am3-s19jproa", "amlogic"),
    # Exact S21+ product identity. Revision/PIC/PSU/storage remain conflicted,
    # so this is deliberately catalog-only and non-installable.
    ("amlogic-s21plus", "amlogic"),
    # Exact existing denied matrix keys: diagnostic family only, no
    # inherited ASIC, board revision, voltage, transport or install fact.
    ("amlogic-s21proplus", "amlogic"),
    ("amlogic-s21plusplus", "amlogic"),
    # S23-generation identity rows (2026-11-05 round-5 registration): both
    # held contract-verified stock BMUs decode-settled (AMLCtrl_H6HB83XXX /
    # AMLCtrl_H1HB83XXX carriers); catalog/diagnostic family only — no ASIC,
    # revision, voltage, transport or install fact inherited from any sibling.
    ("amlogic-s23", "amlogic"),
    ("amlogic-u3s23h", "amlogic"),
    # U2L9H (2026-11-06 round-5 top lane, HAMMER-U3-PARITY §3.5): the
    # prior-gen U2 Scrypt container on the M60S/BCB100 evidence-only
    # pattern — held VNish aml corpus + official tree row; diagnostic
    # family only, no inherited fact, no install route.
    ("amlogic-u2l9h", "amlogic"),
    # CV wave 2b (2026-11-05): the three VNish-overlay cells — diagnostic
    # family only, evidence rows; no inherited fact.
    ("cv1835-s19xp", "cv1835"),
    # Independently rooted S19j XP Cvitek stock inputs and the development model.
    ("cv1835-s19jxp", "cv1835"),
    ("cv1835-t21", "cv1835"),
    ("cv1835-s21plus-hydro", "cv1835"),
    # (2026-11-06 drift pass note: am1-s11 and innosilicon-t2tz surfaced in
    # the coverage sweep but were NOT added here — both carry install-fact
    # rows (evidence-gap class), so the no-install-fact contract of this
    # table does not apply to them.)
    # WhatsMiner M60S (2026-11-06): REMOVED from this pairing — the W12 lane
    # gave it an install-fact row (route stock-whatsminer-m60s-evidence-gap,
    # install_target_state disabled_coming_later), so the "intentionally NO
    # install fact" contract of this table no longer holds for it. Its
    # board_family still derives to the H616 refinement ("whatsminer-h616")
    # with device family "whatsminer"; install stays denied by the fact's own
    # state, not by catalog absence.
    # Pre-existing SUPPORT_MATRIX rows surfaced by the 2026-11-06 drift pass
    # (the M60S registration's row-count move re-ran the coverage sweep):
    # diagnostic families only, no inherited fact.

    # 2026-08-02: DCENT_OS registered `bcb100-s19jpro` as an all-`Denied`
    # `BoardDesc` row, so the `bcb100-s19jpro-passthrough-lab` install fact is
    # no longer published and the exact SKU left the install-fact registry.
    # Hardware identity must still resolve for classification/diagnostics —
    # `preflight.detect_board_target` still returns this string — which is
    # exactly what this seed is for.  Presence here implies NO install route.
    ("bcb100-s19jpro", "bcb100"),
    ("cv1835-s19i", "cv1835"),
    ("cv1835-s19jpro", "cv1835"),
    ("cv1835-s19kpro", "cv1835"),
    ("cv1835-s19xp", "cv1835"),
    ("cv1835-s21", "cv1835"),
    ("cv1835-t19", "cv1835"),
    ("cv1835-t21", "cv1835"),
    # Exact host-evidence identities from the release readiness inventory.
    ("am2-s19kpro-bhb56902-dash", "am2"),
    ("am2-s19kpro-bhb56903", "am2"),
    ("am2-s19kpro-bhb56907", "am2"),
    ("am2-s19xpplus", "am2"),
    ("am2-xil-s19j-xp-bhb56804-dash", "am2"),
    ("am3-bb-s19-classic", "am3-bb"),
    ("am3-bb-s19j-126-nopic", "am3-bb"),
    ("am3-bb-s19j-88-nopic", "am3-bb"),
    ("am3-bb-s19j-plus", "am3-bb"),
    ("am3-bb-s19jpro-a", "am3-bb"),
    ("am3-bb-s19jpro-nopic", "am3-bb"),
    ("am3-bb-s19jpro-pic", "am3-bb"),
    ("am3-bb-s19jpro-plus", "am3-bb"),
    ("am3-bb-s19jpro-plus-nopic", "am3-bb"),
    ("am3-bb-s19jxp", "am3-bb"),
    ("am3-bb-s19kpro", "am3-bb"),
    ("am3-bb-s19pro", "am3-bb"),
    ("am3-bb-s19xp", "am3-bb"),
    ("am3-bb-s19xpplus", "am3-bb"),
    ("am3-s19-126", "amlogic"),
    ("am3-s19-88", "amlogic"),
    ("am3-s19-classic", "amlogic"),
    ("am3-s19j", "amlogic"),
    ("am3-s19j-88-nopic", "amlogic"),
    ("am3-s19jplus", "amlogic"),
    ("am3-s19jpro-nopic", "amlogic"),
    ("am3-s19jpro-nopic-bhb42603", "amlogic"),
    ("am3-s19jpro-nopic-bhb42631", "amlogic"),
    ("am3-s19jpro-nopic-bhb42651", "amlogic"),
    ("am3-s19jpro-pic", "amlogic"),
    ("am3-s19jpro-plus-nopic", "amlogic"),
    ("am3-s19kpro-nopic", "amlogic"),
    ("am3-s19pro-aml", "amlogic"),
    ("am3-s19xp-plus", "amlogic"),
    ("amlogic-s21imm", "amlogic"),
    ("amlogic-s21xpimm", "amlogic"),
    ("bmm100", "stm32mp157c"),
    ("bmm101", "stm32mp157c"),
    ("cv1835-s19", "cv1835"),
    ("cv1835-s19-126", "cv1835"),
    ("cv1835-s19-88", "cv1835"),
    ("cv1835-s19j", "cv1835"),
    ("cv1835-s19j-plus", "cv1835"),
    ("cv1835-s19jpro-nopic", "cv1835"),
    ("cv1835-s19jpro-plus-nopic", "cv1835"),
    ("cv1835-s19jproa", "cv1835"),
    ("cv1835-s19jproplus", "cv1835"),
    ("cv1835-s19jxp-bhb56804-dash", "cv1835"),
    ("cv1835-s19kpro-nopic", "cv1835"),
    ("cv1835-s19kpro-nopic-bhb56902-dash", "cv1835"),
    ("cv1835-s19pro", "cv1835"),
    ("cv1835-s19xp-hydro", "cv1835"),
    ("cv1835-s19xpplus", "cv1835"),
    ("cv1835-t21-bhb68701-dash", "cv1835"),
    ("cv1835-u3s21exph", "cv1835"),
    ("epic-antminer-umc-s19j", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s19jpro", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s19jpro-plus", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s19jxp", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s19kpro", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s19xp", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s21", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s21-plus", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s21pro", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-s21xp", "epic-umc-stm32mp153"),
    ("epic-antminer-umc-t21", "epic-umc-stm32mp153"),
    ("t21-xil-bhb68701-dash", "am2"),
)

# Planning/research rows that do not yet have a production install source.
# These keep simulator and support-matrix coverage tied to the catalog without
# implying a customer-installable artifact. If a future source-of-truth producer
# grows these rows, this pass only augments the existing descriptor.
_RESEARCH_PREVIEW_BOARDS: tuple[
    tuple[
        str,
        str,
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        str,
    ],
    ...,
] = (
    (
        "whatsminer-m60s",
        "whatsminer-h616",
        ("K-series",),
        ("H616",),
        ("WhatsMiner M60S",),
        ("WhatsMiner M60S",),
        ("stock-whatsminer",),
        "whatsminer-h616",
    ),
    (
        "avalon-q-k230",
        "avalon-k230",
        ("A3197/A3198",),
        ("K230",),
        ("Avalon Q",),
        ("Avalon Q",),
        ("stock-canaan",),
        "avalonminer",
    ),
    (
        "avalon-nano3",
        "avalon-home",
        ("A319x",),
        ("K230",),
        ("Avalon Nano 3",),
        ("Avalon Nano 3",),
        ("stock-canaan",),
        "avalonminer-home",
    ),
    # Inventory identity from Canaan's Mini 3 VERSION and estats examples.
    (
        "avalon-mini3",
        "avalon-home",
        ("A3197S",),
        (),
        ("Avalon Mini 3", "Avalon Mini3"),
        ("Avalon Mini 3", "Avalon Mini3"),
        ("stock-canaan",),
        "avalonminer-home",
    ),
    # Canaan Avalon Nano 3S (12x A3197S, K230) — admitted-for-development
    # 2026-11-03 (adversarial campaign lane NANO3S-F, TNA/HPO report finding
    # T-11): the TNA-OS v0.4.7 acquisition unlocked a desk-recovered A3197S
    # register/init map (dcent-avalon-a3197s/src/tna_evidence.rs)
    # and the daemon-side dev-stage profile (``dcent-avalon-proto``
    # ``nano3s_profile``). Identity-only: NO mining engine, and the only
    # install-side evidence is the existing KBURN rail's pinned Nano 3S NAND
    # map + held stock donor (``k230_image_build`` / ``k230_flasher``) —
    # research-preview carries no customer-install claim.
    # Round-5 G3 (2026-11-06, NANO3-NANO3S-GAPMAP): the family now ALSO has
    # a registered dcentrald evidence-retained row (``board_desc.rs``
    # ``avalon-nano3s``, BoardFamily ``k230``) with every install facet
    # denied — the catalog posture above is unchanged by it.
    (
        "avalon-nano3s",
        "avalon-home",
        ("A3197S",),
        ("K230",),
        ("Avalon Nano 3S",),
        ("Avalon Nano 3S",),
        ("stock-canaan",),
        "avalonminer-home",
    ),
    # Canaan Avalon K210 industrial line, A12 generation (manifest
    # dcentos-avalon/gauntlet/k210_models.json targets a1246 /
    # a1246n). Signpost-only rows: each target also carries a non-executable
    # ``stock_canaan`` evidence-gap install fact whose gate posture comes
    # from the K210 gauntlet snapshot (0 gates qualified). ASIC families are
    # the held-firmware set for the line, at line (not per-unit) granularity.
    (
        "avalon-k210-a1246",
        "avalon",
        ("A3200/A3201",),
        ("K210",),
        ("AvalonMiner A1246",),
        ("AvalonMiner A1246",),
        ("stock_canaan",),
        "avalonminer-k210",
    ),
    (
        "avalon-k210-a1246n",
        "avalon",
        ("A3200-Plus",),
        ("K210",),
        ("AvalonMiner A1246N",),
        ("AvalonMiner A1246N",),
        ("stock_canaan",),
        "avalonminer-k210",
    ),
    (
        "future-t23",
        "future",
        ("BM13??",),
        (),
        ("Antminer T23",),
        ("Antminer T23",),
        (),
        "future",
    ),
    (
        "bitaxe-touch",
        "esp32-s3",
        ("BM1370",),
        ("esp32-s3",),
        ("BitAxe Touch",),
        ("BitAxe Touch",),
        ("dcentos-esp",),
        "bitaxe",
    ),
    (
        "bitaxe-gt-touch",
        "esp32-s3",
        ("BM1370",),
        ("esp32-s3",),
        ("BitAxe Turbo Touch",),
        ("BitAxe Turbo Touch",),
        ("dcentos-esp",),
        "bitaxe",
    ),
)

# Crosswalk from the SoC-level ``board_fingerprint.BoardType`` taxonomy to the
# install-classifier board_family taxonomy. A Zynq board is am1 (S9) or am2
# (S17/S19); "bbb" is the BeagleBone am3-bb family; "cvitek" is cv1835.
BOARD_TYPE_TO_FAMILIES: dict[str, tuple[str, ...]] = {
    "zynq": ("am1", "am2"),
    "bbb": ("am3-bb",),
    "amlogic": ("amlogic",),
    "cvitek": ("cv1835",),
    "bcb100": ("bcb100",),
    "unknown": (),
}

_BM_CHIP_RE = re.compile(r"BM\d{3,4}[a-z]?", re.IGNORECASE)

# Per-target ASIC truth for board_targets whose GENERATION carries more than one
# chip, so the row-granularity ingestion would otherwise attach the whole set.
# This is the load-bearing safety split the antminer_roadmap documents in prose
# ("S21 Pro / S21 XP carry BM1370 (3 nm) not BM1368"): base S21 / S21 Hydro / CV
# S21 are BM1368, while S21 Pro and S21 XP are BM1370. Encoding it structurally
# (not by substring ordering + notes) lets the route-safety gate assert a BM1370
# unit can never resolve to the BM1368 path and vice versa. Seeded from the
# roadmap — no invented data. A target NOT listed here keeps its generation's
# ASIC set (honest "this generation includes these chips").
_PER_TARGET_ASIC: dict[str, tuple[str, ...]] = {
    # 2026-08-03 mapping correction (W8-G): the "+" variants carry BM1397 and
    # the "e" variants (S17e/T17e) carry BM1396 -- operator-confirmed, and
    # corroborated by four independent sources including the vendor power
    # catalog. The prior reversal originated in PR-056
    # (research/s17/2026-05-16-bm1396-vs-bm1397-disambiguation.md),
    # whose model attribution is retracted in that document's correction banner.
    # NOTE: "BM1397E" on the base S17 row remains exactly as seeded and is not
    # inherited by the now-catalogued S17e/T17e evidence identities. The exact
    # e-variant rows use the separately documented BM1396 classification.
    "am2-s17": ("BM1397", "BM1397E"),
    "am2-s17e": ("BM1396",),
    "am2-s17plus": ("BM1397",),
    "am2-t17": ("BM1397",),
    "am2-t17e": ("BM1396",),
    "am2-t17plus": ("BM1397",),
    "am2-s19plus": ("BM1398",),
    "amlogic-s19xp": ("BM1366",),
    "amlogic-s19jxp": ("BM1366",),
    "amlogic-s19jproplus": ("BM1362",),
    "amlogic-s21": ("BM1368",),
    "cv1835-s21": ("BM1368",),
    # 2026-09-13: target renamed xil-s21-hydro -> s21-hydro-xil; the old key
    # silently no-op'd (`if target in acc`) and dropped the S21 Hydro unit
    # from the BM1368-vs-BM1370 per-target safety split.
    "s21-hydro-xil": ("BM1368",),
    "amlogic-s21pro": ("BM1370",),
    "amlogic-s21xp": ("BM1370",),
    "amlogic-s21plus": ("BM1370",),
    # Wave-14 support-matrix-gate (2026-10-15): per-target truth for the two
    # new ENGINE-BETA evidence seeds, pinned from the skus.conf registry rows
    # (S19a = BHB28611 BM1398 72/chain; S19j Pro A = BHB42603/31/51 A126
    # BM1362 3x126) so the safety split stays row-exact, not generation-mix.
    "am2-s19a": ("BM1398",),
    "am3-s19jproa": ("BM1362",),
}


@dataclass(frozen=True)
class BoardDescriptor:
    """One reconciled board_target and everything known about it."""

    board_target: str
    board_family: str
    asic_families: tuple[str, ...] = ()
    control_board_families: tuple[str, ...] = ()
    representative_models: tuple[str, ...] = ()
    product_families: tuple[str, ...] = ()
    source_firmwares: tuple[str, ...] = ()
    generation: str = ""
    #: True when at least one install fact references this target (it is a real
    #: install-route target, not a planning/catalog-only row).
    installable: bool = False
    #: Which producers contributed to this descriptor (provenance/audit).
    sources: tuple[str, ...] = ()
    #: Classifier match tokens (populated by the classifier-unification step;
    #: empty in the spine so no behaviour depends on it yet).
    match_tokens: tuple[str, ...] = field(default=())

    @property
    def asic_chips(self) -> tuple[str, ...]:
        """BM#### chip identifiers extracted from ``asic_families`` (dedup,
        ordered). ``('6x BM1366',)`` yields ``('BM1366',)``.

        Safety-critical targets are PER-TARGET disambiguated via
        ``_PER_TARGET_ASIC`` — notably the BM1370-vs-BM1368 split, so
        ``amlogic-s21`` reports ``{BM1368}`` while ``amlogic-s21pro`` /
        ``amlogic-s21xp`` report ``{BM1370}`` (enforced by
        ``tests/test_asic_route_safety.py``). Targets NOT in that map keep their
        generation's whole ASIC set (e.g. the am1-s9 family's
        ``{BM1387, BM1391, BM1393}``) — for those, ``asic_chips`` is
        generation granularity, so treat a multi-chip result as "this
        generation includes these chips", not a per-target guarantee.
        """
        seen: list[str] = []
        for token in self.asic_families:
            for match in _BM_CHIP_RE.findall(token):
                canon = match.upper()
                if canon not in seen:
                    seen.append(canon)
        return tuple(seen)

    def to_dict(self) -> dict:
        device_family = device_family_for_board_family(self.board_family)
        return {
            "board_target": self.board_target,
            "board_family": self.board_family,
            "device_family": device_family,
            "install_target_state": install_target_state_for_board_target(self.board_target),
            "asic_families": list(self.asic_families),
            "asic_chips": list(self.asic_chips),
            "control_board_families": list(self.control_board_families),
            "representative_models": list(self.representative_models),
            "product_families": list(self.product_families),
            "source_firmwares": list(self.source_firmwares),
            "generation": self.generation,
            "installable": self.installable,
            "sources": list(self.sources),
            "match_tokens": list(self.match_tokens),
        }


@dataclass(frozen=True)
class EspBoardVersionDescriptor:
    """One ESP/Bitaxe runtime board_version row mirrored from dcentaxe-hal."""

    board_version: str
    board_target: str
    model_key: str
    asic: str
    chip_count: int
    power_controller: str
    fan_controller: str
    temp_sensor: str
    has_ina260: bool
    display_kind: str
    live_proof: str
    support_status: str

    def to_dict(self) -> dict:
        return {
            "board_version": self.board_version,
            "board_target": self.board_target,
            "model_key": self.model_key,
            "asic": self.asic,
            "chip_count": self.chip_count,
            "power_controller": self.power_controller,
            "fan_controller": self.fan_controller,
            "temp_sensor": self.temp_sensor,
            "has_ina260": self.has_ina260,
            "display_kind": self.display_kind,
            "live_proof": self.live_proof,
            "support_status": self.support_status,
        }


ESP_BOARD_VERSION_PROFILES: tuple[EspBoardVersionDescriptor, ...] = (
    # ── MIRROR OF dcentaxe-hal/src/board.rs `BoardVersionProfile::ALL` ──
    # Row-for-row, in source order. Regenerate rather than hand-edit; the
    # drift gate in tests/test_board_catalog_consistency.py re-parses the
    # Rust array and fails on any divergence.
    #
    # Rows whose peripherals are all `None` (Hammer BC0x and DC0x) are
    # honest: no driver exists for those parts, so the firmware refuses
    # mining fail-closed on them. `MSBT0501` rows are the Hammer DC0x
    # SCRYPT boards — the only non-SHA-256 entries in the registry.
    EspBoardVersionDescriptor("2.2", "bitaxe-max", "Max", "BM1397", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("102", "bitaxe-max", "Max", "BM1397", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("0.11", "bitaxe-ultra", "Ultra", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("201", "bitaxe-ultra", "Ultra", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("202", "bitaxe-ultra", "Ultra", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("203", "bitaxe-ultra", "Ultra", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("204", "bitaxe-ultra", "Ultra", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("205", "bitaxe-ultra", "Ultra", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("207", "bitaxe-ultra", "Ultra", "BM1366", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "host", "supported"),
    EspBoardVersionDescriptor("302", "bitaxe-hex-ultra", "HexUltra", "BM1366", 6, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("303", "bitaxe-hex-ultra", "HexUltra", "BM1366", 6, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("400", "bitaxe-supra", "Supra", "BM1368", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("401", "bitaxe-supra", "Supra", "BM1368", 1, "Ds4432u", "Emc2101", "Emc2101", True, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("402", "bitaxe-supra", "Supra", "BM1368", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "host", "supported"),
    EspBoardVersionDescriptor("403", "bitaxe-supra", "Supra", "BM1368", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "host", "supported"),
    EspBoardVersionDescriptor("600", "bitaxe-gamma", "Gamma", "BM1370", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "focused-run", "supported"),
    EspBoardVersionDescriptor("601", "bitaxe-gamma", "Gamma", "BM1370", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "focused-run", "supported"),
    EspBoardVersionDescriptor("602", "bitaxe-gamma", "Gamma", "BM1370", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "focused-run", "supported"),
    EspBoardVersionDescriptor("603", "bitaxe-gamma", "Gamma", "BM1370", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "focused-run", "supported"),
    EspBoardVersionDescriptor("650", "bitaxe-gamma-duo", "GammaDuo", "BM1370", 2, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("701", "bitaxe-hex-supra", "HexSupra", "BM1368", 6, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "focused-run", "experimental"),
    EspBoardVersionDescriptor("702", "bitaxe-hex-supra", "HexSupra", "BM1368", 6, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "focused-run", "experimental"),
    EspBoardVersionDescriptor("801", "bitaxe-gt", "GammaTurbo", "BM1370", 2, "Tps546", "Emc2103", "Emc2103", False, "Ssd1306", "focused-run", "experimental"),
    EspBoardVersionDescriptor("900", "dcent-axe-bm1397", "DcentAxeBm1397", "BM1397", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("910", "dcent-axe-quad-bm1397", "DcentAxeQuadBm1397", "BM1397", 4, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("920", "dcent-axe-hex-bm1397", "DcentAxeHexBm1397", "BM1397", 6, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("9010", "dcent-axe-bm1397", "DcentAxeBm1397", "BM1397", 1, "Tps546", "Emc2101", "Emc2101", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("9040", "dcent-axe-quad-bm1397", "DcentAxeQuadBm1397", "BM1397", 4, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("9060", "dcent-axe-hex-bm1397", "DcentAxeHexBm1397", "BM1397", 6, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "host", "experimental"),
    EspBoardVersionDescriptor("3001", "hammer-bc01", "HammerBc01", "BM1370", 1, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("3011", "hammer-bc01-pro", "HammerBc01Pro", "BM1373", 1, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("3002", "hammer-bc02", "HammerBc02", "BM1370", 2, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("3004", "hammer-bc04", "HammerBc04", "BM1370", 4, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("hammer-bc01", "hammer-bc01", "HammerBc01", "BM1370", 1, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("hammer-bc01-pro", "hammer-bc01-pro", "HammerBc01Pro", "BM1373", 1, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("hammer-bc02", "hammer-bc02", "HammerBc02", "BM1370", 2, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("hammer-bc04", "hammer-bc04", "HammerBc04", "BM1370", 4, "None", "None", "None", False, "None", "host", "experimental"),
    EspBoardVersionDescriptor("3102", "hammer-dc02", "HammerDc02", "MSBT0501", 2, "None", "None", "None", False, "None", "none", "experimental"),
    EspBoardVersionDescriptor("3104", "hammer-dc04", "HammerDc04", "MSBT0501", 4, "None", "Emc2302", "None", False, "None", "none", "experimental"),
    EspBoardVersionDescriptor("3106", "hammer-dc06", "HammerDc06", "MSBT0501", 6, "None", "Emc2302", "None", False, "None", "none", "experimental"),
    EspBoardVersionDescriptor("2006", "lucky-lv06", "LuckyLv06", "BM1366", 1, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "none", "experimental"),
    EspBoardVersionDescriptor("2007", "lucky-lv07", "LuckyLv07", "BM1366", 2, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "none", "experimental"),
    EspBoardVersionDescriptor("2008", "lucky-lv08", "LuckyLv08", "BM1366", 9, "Tps546", "Emc2302", "Tmp1075", False, "Ssd1306", "none", "experimental"),
    # Nerd multi-ASIC + Q-series `4XXX` rows. These boards publish no vendor
    # board_version of their own (upstream's whole line inherits m_version 501),
    # so the 4-digit strings are D-Central's, allocated like Hammer's 3XXX and
    # Lucky's 2XXX. Display is TDisplayS3: honest metadata for the panel that is
    # fitted, even though the firmware runs headless for want of an ST7789 driver.
    EspBoardVersionDescriptor("4001", "nerdqx", "NerdQX", "BM1370", 4, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4002", "nerdhaxe-gamma", "NerdHaxeGamma", "BM1370", 6, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4003", "nerdeko", "NerdEko", "BM1370", 12, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4370", "q1370", "Q1370", "BM1370", 4, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4373", "q1373", "Q1373", "BM1373", 4, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    # NerdAxe single-ASIC pair. These DO publish vendor versions (204 / 200) but
    # both land inside the BitAxe Ultra namespace, and "204" is already a real
    # BitAxe Ultra row — so they take 4XXX like the rest. NerdAxe is BM1366 on a
    # DS4432U; the γ is BM1370 on a TPS546. They were one mislabelled row.
    EspBoardVersionDescriptor("4004", "nerdaxe", "NerdAxe", "BM1366", 1, "Ds4432u", "Emc2101", "Emc2101", True, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4005", "nerdaxe-gamma", "NerdAxeGamma", "BM1370", 1, "Tps546", "Emc2101", "Emc2101", False, "TDisplayS3", "host", "experimental"),
    # Canonical rows replacing the last five cross-board borrowed profiles in
    # dcentaxe-hal. These mirror Rust identity/peripheral metadata only; host
    # evidence keeps every row Experimental and grants no live energization.
    EspBoardVersionDescriptor("4006", "nerdqaxe-plus", "NerdQaxePlus", "BM1368", 4, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4007", "nerdqaxe-pp", "NerdQaxePP", "BM1370", 4, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("502", "nerdqaxe-pp", "NerdQaxePP", "BM1370", 4, "Tps546", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4008", "nerdoctaxe-plus", "NerdOctaxePlus", "BM1368", 8, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4009", "nerdoctaxe-gamma", "NerdOctaxeGamma", "BM1370", 8, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
    EspBoardVersionDescriptor("4010", "nerdnos", "NerdNOS", "BM1397", 1, "None", "None", "None", False, "None", "host", "experimental"),
    # BitForge — a new vendor, so it opens its own century. The board publishes
    # no version string at all (forge-os identifies it by a compile-time enum),
    # so there is nothing to collide with. 2x BM1370 in PARALLEL on one
    # TPS546A24 rail; its two EMC2101s sit behind a PCA9544A bus mux at 0x70 on
    # channels 2/3. Headless: two status LEDs, no panel.
    EspBoardVersionDescriptor("4100", "bitforge-nano", "BitForgeNano", "BM1370", 2, "Tps546", "Emc2101", "Emc2101", True, "None", "host", "experimental"),
    EspBoardVersionDescriptor("4200", "bitaxe-naja", "BitaxeNaja", "BM1373", 2, "Tps546", "Emc2103", "Emc2103", False, "None", "host", "experimental"),
)

# Supplemental ESP32 target rail profiles for touch-accessory and original
# NerdQAxe targets whose hardware revision IDs share/extend the base Bitaxe
# TPS546 / Nerd multi-phase lines. Kept separate from ESP_BOARD_VERSION_PROFILES
# so the 1:1 Rust `BoardVersionProfile::ALL` drift gate stays exact while
# `esp_rail_risk` and `build_board_catalog` recognize `bitaxe-touch` (602),
# `bitaxe-gt-touch` (802), and `nerdqaxe` (4000) without false-positive DS4432U gates.
ESP_SUPPLEMENTAL_RAIL_PROFILES: tuple[EspBoardVersionDescriptor, ...] = (
    EspBoardVersionDescriptor("602", "bitaxe-touch", "Touch", "BM1370", 1, "Tps546", "Emc2101", "Emc2101", False, "BapTouch", "host", "experimental"),
    EspBoardVersionDescriptor("802", "bitaxe-gt-touch", "GtTouch", "BM1370", 2, "Tps546", "Emc2103", "Emc2103", False, "BapTouch", "host", "experimental"),
    EspBoardVersionDescriptor("4000", "nerdqaxe", "NerdQaxe", "BM1366", 4, "Tps5364x", "Emc2302", "Tmp1075", False, "TDisplayS3", "host", "experimental"),
)


def _family_from_target(board_target: str) -> str:
    for prefix, family in _FAMILY_BY_PREFIX:
        if board_target.startswith(prefix):
            return family
    return "unknown"


class _Acc:
    """Mutable accumulator used only while merging producers."""

    __slots__ = (
        "board_target", "board_family", "asic_families", "control_board_families",
        "representative_models", "product_families", "source_firmwares",
        "generation", "installable", "sources",
    )

    def __init__(self, board_target: str) -> None:
        self.board_target = board_target
        self.board_family = ""
        self.asic_families: list[str] = []
        self.control_board_families: list[str] = []
        self.representative_models: list[str] = []
        self.product_families: list[str] = []
        self.source_firmwares: list[str] = []
        self.generation = ""
        self.installable = False
        self.sources: list[str] = []

    @staticmethod
    def _add(seq: list[str], values) -> None:
        for v in values:
            if v and v not in seq:
                seq.append(v)

    def freeze(self) -> BoardDescriptor:
        family = self.board_family or _family_from_target(self.board_target)
        return BoardDescriptor(
            board_target=self.board_target,
            board_family=family,
            asic_families=tuple(self.asic_families),
            control_board_families=tuple(self.control_board_families),
            representative_models=tuple(self.representative_models),
            product_families=tuple(self.product_families),
            source_firmwares=tuple(sorted(set(self.source_firmwares))),
            generation=self.generation,
            installable=self.installable,
            sources=tuple(self.sources),
        )


def build_board_catalog() -> tuple[BoardDescriptor, ...]:
    """Ingest every board producer and return the merged descriptor set.

    Deterministic (sorted by ``board_target``). Pure — no I/O, no device
    contact. Recomputed fresh each call; callers that want the cached view use
    :func:`iter_boards`.
    """
    # Local imports keep this module import-cheap and avoid a cycle with
    # installer (which imports a lot of the tree).
    from dcent_toolbox.core.antminer_roadmap import build_antminer_roadmap
    from dcent_toolbox.core.installer import (
        BITAXE_DCENTOS_ESP_TARGETS,
        iter_install_support_facts,
    )
    from dcent_toolbox.core.zynq_stock_boot_inputs import SUPPORTED_TARGETS

    acc: dict[str, _Acc] = {}

    def get(target: str) -> _Acc:
        if target not in acc:
            acc[target] = _Acc(target)
        return acc[target]

    # Pass 1 — install facts are authoritative for board_family + installable.
    for fact in iter_install_support_facts():
        target = fact.board_target
        if not target:
            continue
        a = get(target)
        # First fact to name the family wins; facts for one target agree.
        if not a.board_family and fact.board_family:
            a.board_family = fact.board_family
        if fact.install_target_state != "disabled_coming_later":
            a.installable = True
        a._add(a.product_families, (fact.product_family,))
        a._add(a.source_firmwares, (fact.source_firmware,))
        if "install-facts" not in a.sources:
            a.sources.append("install-facts")

    # Pass 2 — roadmap adds the ASIC/control-board/model/generation join.
    for row in build_antminer_roadmap():
        for target in row.board_targets:
            if not target:
                continue
            a = get(target)
            a._add(a.asic_families, row.asic_families)
            a._add(a.control_board_families, row.control_board_families)
            a._add(a.representative_models, row.representative_models)
            if not a.generation:
                a.generation = row.generation
            if "antminer-roadmap" not in a.sources:
                a.sources.append("antminer-roadmap")

    # Pass 3 — BITAXE ESP targets carry their own ASIC + display name.
    for entry in BITAXE_DCENTOS_ESP_TARGETS:
        # (board_target, display_name, asic, note)
        target = entry[0]
        display = entry[1] if len(entry) > 1 else ""
        asic = entry[2] if len(entry) > 2 else ""
        a = get(target)
        a._add(a.asic_families, (asic,))
        a._add(a.representative_models, (display,))
        if not a.generation:
            a.generation = "bitaxe"
        if "bitaxe-targets" not in a.sources:
            a.sources.append("bitaxe-targets")

    # Pass 4 — coarse family-level fallback targets the classifier emits.
    for target, family in _CLASSIFIER_FALLBACK_BOARDS:
        a = get(target)
        if not a.board_family:
            a.board_family = family
        if "classifier-fallback" not in a.sources:
            a.sources.append("classifier-fallback")

    # Pass 5 - exact non-installable evidence identities. These must remain
    # catalog-visible for classification/diagnostics without becoming install
    # facts merely to satisfy referential integrity.
    for target, family in _NONINSTALLABLE_EVIDENCE_BOARDS:
        a = get(target)
        if not a.board_family:
            a.board_family = family
        if "noninstallable-evidence" not in a.sources:
            a.sources.append("noninstallable-evidence")

    # Authenticated stock boot-input profiles identify precise boards. The
    # catalog can resolve those identities without granting install authority.
    for target in SUPPORTED_TARGETS:
        a = get(target)
        if not a.board_family:
            a.board_family = "am2"
        a.sources.append("stock-boot-inputs")

    # Pass 6 - research/experimental family rows that are known enough for
    # host-only simulation and support-matrix binding, but not production
    # install/release claims.
    for (
        target,
        family,
        asics,
        control_boards,
        models,
        products,
        firmwares,
        generation,
    ) in _RESEARCH_PREVIEW_BOARDS:
        a = get(target)
        if not a.board_family:
            a.board_family = family
        a._add(a.asic_families, asics)
        a._add(a.control_board_families, control_boards)
        a._add(a.representative_models, models)
        a._add(a.product_families, products)
        a._add(a.source_firmwares, firmwares)
        if not a.generation:
            a.generation = generation
        if "research-preview" not in a.sources:
            a.sources.append("research-preview")

    # Pass 7 — ESP board-version profiles already mirror dcentaxe-hal. Ingest
    # their board_targets so SUPPORT_MATRIX / lookup_board see Hammer, Nerd,
    # Lucky, Gamma Duo/GT, and DCENT_axe without a second transcribed table.
    for profile in (*ESP_BOARD_VERSION_PROFILES, *ESP_SUPPLEMENTAL_RAIL_PROFILES):
        target = profile.board_target
        if not target:
            continue
        a = get(target)
        if not a.board_family:
            a.board_family = _family_from_target(target) or "esp32-s3"
        a._add(a.asic_families, (profile.asic,))
        a._add(a.representative_models, (profile.model_key,))
        if not a.generation:
            a.generation = "bitaxe"
        if "esp-board-version" not in a.sources:
            a.sources.append("esp-board-version")

    # Per-target ASIC disambiguation (the BM1370-vs-BM1368 safety split and any
    # other documented per-target chip). REPLACES the generation set for the
    # listed targets so asic_chips is per-target truth, not a whole-row mix.
    for target, chips in _PER_TARGET_ASIC.items():
        if target in acc:
            acc[target].asic_families = list(chips)
            if "per-target-asic" not in acc[target].sources:
                acc[target].sources.append("per-target-asic")

    return tuple(acc[t].freeze() for t in sorted(acc))


# ── Cached read-only views ────────────────────────────────────────────────
_CATALOG: Optional[tuple[BoardDescriptor, ...]] = None
_BY_TARGET: Optional[dict[str, BoardDescriptor]] = None
_ESP_BY_VERSION: Optional[dict[str, EspBoardVersionDescriptor]] = None


def _ensure() -> tuple[tuple[BoardDescriptor, ...], dict[str, BoardDescriptor]]:
    global _CATALOG, _BY_TARGET
    if _CATALOG is None or _BY_TARGET is None:
        _CATALOG = build_board_catalog()
        _BY_TARGET = {d.board_target: d for d in _CATALOG}
    return _CATALOG, _BY_TARGET


def iter_boards() -> tuple[BoardDescriptor, ...]:
    """Return every board descriptor (cached, sorted by ``board_target``)."""
    return _ensure()[0]


def iter_esp_board_versions() -> tuple[EspBoardVersionDescriptor, ...]:
    """Return ESP/Bitaxe runtime board_version descriptors (1:1 Rust mirror)."""
    return ESP_BOARD_VERSION_PROFILES


def iter_esp_rail_profiles() -> tuple[EspBoardVersionDescriptor, ...]:
    """Return all ESP32 rail descriptors including Bitaxe Touch (602) & GT-Touch (802)."""
    return (*ESP_BOARD_VERSION_PROFILES, *ESP_SUPPLEMENTAL_RAIL_PROFILES)


def lookup_esp_board_version(
    board_version: str,
    *,
    board_target: Optional[str] = None,
) -> Optional[EspBoardVersionDescriptor]:
    """Return the ESP descriptor for a runtime board_version (optionally scoped by target)."""
    key = board_version.strip()
    if board_target:
        target_key = board_target.strip().lower()
        for desc in iter_esp_rail_profiles():
            if desc.board_version == key and desc.board_target == target_key:
                return desc
    global _ESP_BY_VERSION
    if _ESP_BY_VERSION is None:
        _ESP_BY_VERSION = {d.board_version: d for d in ESP_BOARD_VERSION_PROFILES}
    found = _ESP_BY_VERSION.get(key)
    if found is not None:
        return found
    for desc in ESP_SUPPLEMENTAL_RAIL_PROFILES:
        if desc.board_version == key:
            return desc
    return None


def lookup_board(board_target: str) -> Optional[BoardDescriptor]:
    """Return the descriptor for ``board_target`` or ``None``."""
    return _ensure()[1].get(board_target)


def lookup_by_model(model: str) -> Optional[BoardDescriptor]:
    """Best-effort: first board whose representative models include ``model``.

    Case-insensitive substring match. Roadmap models are per-generation, so
    this can be ambiguous across variants of one generation; it is a
    convenience lookup, not the install classifier.
    """
    if not model:
        return None
    needle = model.strip().lower()
    for descriptor in iter_boards():
        for candidate in descriptor.representative_models:
            if needle == candidate.lower() or needle in candidate.lower():
                return descriptor
    return None


def known_board_targets() -> frozenset:
    """Every board_target the catalog knows."""
    return frozenset(_ensure()[1])


def known_board_families() -> frozenset:
    """Every canonical board_family across the catalog (post-alias)."""
    return frozenset(d.board_family for d in iter_boards())


def resolve_board_family(name: str) -> str:
    """Map a family label through :data:`BOARD_FAMILY_ALIASES` to canonical."""
    return BOARD_FAMILY_ALIASES.get(name, name)


def device_family_for_board_family(board_family: str) -> str:
    """Return the DCENT_OS device-family token for a toolbox board family."""
    family = resolve_board_family((board_family or "").strip())
    return _DEVICE_FAMILY_BY_BOARD_FAMILY.get(family, "unknown")


def device_family_for_board_target(board_target: str) -> str:
    """Return the DCENT_OS device-family token for a board target."""
    descriptor = lookup_board(board_target)
    if descriptor is not None:
        return device_family_for_board_family(descriptor.board_family)
    return device_family_for_board_family(_family_from_target(board_target or ""))


def install_target_state_for_device_family(device_family: str) -> str:
    """Return whether DCENT_OS install is enabled for a device family."""
    family = (device_family or "unknown").strip()
    if family in _DCENT_OS_INSTALL_ENABLED_DEVICE_FAMILIES:
        return "enabled"
    return "disabled_coming_later"


def install_target_state_for_board_family(board_family: str) -> str:
    """Return the DCENT_OS install posture for a toolbox board family."""
    return install_target_state_for_device_family(
        device_family_for_board_family(board_family)
    )


def install_target_state_for_board_target(board_target: str) -> str:
    """Return the DCENT_OS install posture for a board target."""
    descriptor = lookup_board(board_target)
    if descriptor is None or not descriptor.installable:
        return "disabled_coming_later"
    return install_target_state_for_device_family(
        device_family_for_board_family(descriptor.board_family)
    )


def is_known_board_family(name: str) -> bool:
    """True if ``name`` (after alias resolution) is a catalog board_family."""
    return resolve_board_family(name) in known_board_families()


def resolve_asic_for_target(board_target: str) -> str:
    """Return the SINGLE ASIC chip for ``board_target``, or ``""``.

    Deliberately conservative for safety: returns a chip ONLY when the target
    resolves to exactly one chip (e.g. ``am2-s19jpro-zynq`` → ``BM1362``,
    ``amlogic-s21pro`` → ``BM1370``). A multi-chip generation set (e.g. the
    am1-s9 family) or an unknown target returns ``""`` — we never guess WHICH
    chip of a generation a device is, which is exactly what would let a BM1370
    unit be mislabelled BM1368. Callers wanting the full set use
    :func:`asic_chips_for_target`.
    """
    chips = asic_chips_for_target(board_target)
    if len(chips) == 1:
        return next(iter(chips))
    return ""


def asic_chips_for_target(board_target: str) -> frozenset:
    """BM#### chips associated with ``board_target`` (empty if unknown).

    The safety-critical BM1370-vs-BM1368 split IS per-target here:
    ``asic_chips_for_target("amlogic-s21")`` is ``{BM1368}`` and
    ``asic_chips_for_target("amlogic-s21pro")`` is ``{BM1370}`` (see
    ``_PER_TARGET_ASIC`` + ``tests/test_asic_route_safety.py``). Non-safety
    multi-chip generations (e.g. the am1-s9 family) still return the whole
    generation set — see :attr:`BoardDescriptor.asic_chips`.
    """
    descriptor = lookup_board(board_target)
    return frozenset(descriptor.asic_chips) if descriptor else frozenset()


def families_for_board_type(board_type: str) -> tuple[str, ...]:
    """Map a ``board_fingerprint.BoardType`` value to catalog families."""
    return BOARD_TYPE_TO_FAMILIES.get(board_type, ())


def board_catalog_dict() -> dict:
    """Machine-readable catalog view (schema_version envelope, sorted)."""
    return {
        "schema_version": 1,
        "kind": "board_catalog",
        "boards": [d.to_dict() for d in iter_boards()],
        "esp_board_versions": [d.to_dict() for d in iter_esp_board_versions()],
    }
