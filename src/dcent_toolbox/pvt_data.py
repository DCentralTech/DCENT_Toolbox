# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""W13.D3 — Per-SKU PVT (Process-Voltage-Temperature) envelope data.

Mirrors the canonical Rust source of truth in
dcentos/dcentrald/dcentrald-silicon-profiles/src/bm1362.rs
which itself ports the C-side ``pvt_entry_t`` table from
``RE_DELIVERABLES/RE_DELIVERABLES/pvt_tables.h`` (auto-generated from
stock CVCtrl/BBCtrl ``levels.json``).

This Python mirror is local-only — ``device_contact: none`` for any
caller. It exists so the toolbox CLI can answer ``dcent pvt show`` /
``dcent pvt validate`` without an HTTP call to the daemon and without
requiring a live miner.

Source citations
----------------
- ``RE_DELIVERABLES/RE_DELIVERABLES/pvt_tables.h`` (PVT_ENTRY_BHB42xxx
  + PVT_LEVELS_BHB42xxx + PVT_FALLBACK).
- ``RE_DELIVERABLES/RE_DELIVERABLES/levels_json_pvt_validation.md``
  (per-SKU envelope rationale + 4000 W high-bin family analysis).
- dcentos/dcentrald/dcentrald-silicon-profiles/src/bm1362.rs
  W13.C2 expansion (``Bm1362SkuFlags`` semantics: ``voltage_fixed``,
  ``mix_levels``, ``inverted_curve``, ``requires_apw12_plus``).

Family map (mirrors Rust ``Bm1362HashboardSku::flags()``)
---------------------------------------------------------
- Standard:              BHB42601 / BHB42603 / BHB42621 / BHB42641
- Extended-low:          BHB42631 / BHB42632 / BHB42651
- High-bin:              BHB42801 / BHB42811 / BHB42821 (PSU unresolved)
- High-bin extended:     BHB42831 (PSU unresolved)
- Fixed-V preset:        BHB42803 (voltage_fixed=True; PSU unresolved;
                         3 chains, 84 ASICs/chain)
- Mid-band mixable:      BHB42611 (mix_levels=True; W13 ships
                         symmetric-only dispatch — per-chain asymmetric
                         dispatch deferred to W14+)
- Efficiency-optimised:  BHB42701 (PSU unresolved)
- Low-power salvage:     BHB42841 (PSU unresolved; inverted_curve=True — freq down
                         requires volt up)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Per-SKU envelope record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PvtEnvelope:
    """Per-SKU operating envelope record.

    Mirrors the Rust ``Bm1362HashboardSku`` + ``Bm1362SkuFlags`` pair plus
    the canonical (freq, volt) tier table. Field semantics match
    ``pvt_tables.h`` ``pvt_entry_t`` exactly.
    """

    name: str
    freq_min: int
    freq_max: int
    volt_min: int
    volt_max: int
    voltage_fixed: bool
    mix_levels_supported: bool
    # True/False only when exact evidence settles the PSU binding. None is
    # deliberately distinct: it means unresolved and remains an install
    # blocker for identity-only BHB427/BHB428 rows.
    requires_apw12_plus: Optional[bool]
    inverted_curve: bool
    chain_count: int
    asics_per_chain: int
    grade: bool
    # Canonical (freq_mhz, volt_mv) tiers — one row per frequency tier,
    # picking the lowest stable voltage at that freq. Matches the Rust
    # const ``BHBxxxxx_FREQ_VOLT_TABLE`` byte-for-byte.
    levels: tuple[tuple[int, int], ...] = field(default_factory=tuple)

    def freq_in_envelope(self, freq_mhz: int) -> bool:
        """Inclusive freq range check."""
        return self.freq_min <= freq_mhz <= self.freq_max

    def volt_in_envelope(self, volt_mv: int) -> bool:
        """Inclusive volt range check.

        For ``voltage_fixed`` SKUs (BHB42803), volt_min == volt_max so
        only the single fixed voltage validates.
        """
        return self.volt_min <= volt_mv <= self.volt_max


# ---------------------------------------------------------------------------
# 15 BHB42xxx SKUs — full table
# ---------------------------------------------------------------------------
#
# Canonical level tables (one row per freq tier, lowest stable voltage).
# Mirrors ``BHBxxxxx_FREQ_VOLT_TABLE`` consts in
# ``dcentrald-silicon-profiles/src/bm1362.rs``.

_BHB42601_LEVELS = (
    (545, 1320),
    (525, 1330),
    (505, 1345),
    (485, 1360),
    (465, 1380),
)

_BHB42631_LEVELS = (
    (545, 1320),
    (525, 1330),
    (505, 1345),
    (485, 1360),
    (465, 1380),
    (440, 1340),
)

_BHB42801_LEVELS = (
    (675, 1530),
    (645, 1545),
    (615, 1565),
    (585, 1600),
)

_BHB42831_LEVELS = (
    (675, 1530),
    (645, 1530),
    (615, 1530),
    (585, 1540),
)

_BHB42803_LEVELS = (
    (675, 1530),
    (645, 1530),
    (615, 1530),
    (585, 1530),
)

_BHB42611_LEVELS = (
    (670, 1320),
    (650, 1340),
    (630, 1360),
    (610, 1380),
)

_BHB42701_LEVELS = (
    (575, 1240),
    (550, 1240),
    (525, 1240),
    (500, 1220),
)

_BHB42841_LEVELS = (
    (475, 1360),
    (450, 1360),
    (430, 1360),
    (410, 1360),
)


# Standard family: BHB42601 / BHB42603 / BHB42621 / BHB42641 share the
# same envelope per pvt_tables.h:153-155 ``#define PVT_ENTRY_BHB42603
# PVT_ENTRY_BHB42601`` etc.
def _standard_family(name: str) -> PvtEnvelope:
    return PvtEnvelope(
        name=name,
        freq_min=465,
        freq_max=545,
        volt_min=1320,
        volt_max=1380,
        voltage_fixed=False,
        mix_levels_supported=False,
        requires_apw12_plus=False,
        inverted_curve=False,
        chain_count=4,
        asics_per_chain=126,
        grade=True,
        levels=_BHB42601_LEVELS,
    )


def _extended_low_family(name: str) -> PvtEnvelope:
    return PvtEnvelope(
        name=name,
        freq_min=440,
        freq_max=545,
        volt_min=1320,
        volt_max=1380,
        voltage_fixed=False,
        mix_levels_supported=False,
        requires_apw12_plus=False,
        inverted_curve=False,
        chain_count=4,
        asics_per_chain=126,
        grade=True,
        levels=_BHB42631_LEVELS,
    )


def _high_bin_family(name: str) -> PvtEnvelope:
    # The held ePIC evidence proves SKU/ASIC identity, not a PSU binding.
    return PvtEnvelope(
        name=name,
        freq_min=615,
        freq_max=675,
        volt_min=1530,
        volt_max=1600,
        voltage_fixed=False,
        mix_levels_supported=False,
        requires_apw12_plus=None,
        inverted_curve=False,
        chain_count=4,
        asics_per_chain=88,
        grade=True,
        levels=_BHB42801_LEVELS,
    )


# Authoritative table — 15 BHB42xxx SKUs. Aliases are materialised as
# distinct entries (callers that want canonical SKU lookups get a stable
# record per SKU string).
PVT_ENVELOPES: dict[str, PvtEnvelope] = {
    # --- Standard family ---
    "BHB42601": _standard_family("BHB42601"),
    "BHB42603": _standard_family("BHB42603"),
    "BHB42621": _standard_family("BHB42621"),
    "BHB42641": _standard_family("BHB42641"),
    # --- Extended-low family ---
    "BHB42631": _extended_low_family("BHB42631"),
    "BHB42632": _extended_low_family("BHB42632"),
    "BHB42651": _extended_low_family("BHB42651"),
    # --- High-bin family (PSU binding unresolved) ---
    "BHB42801": _high_bin_family("BHB42801"),
    "BHB42811": _high_bin_family("BHB42811"),
    "BHB42821": _high_bin_family("BHB42821"),
    # --- High-bin extended (PSU binding unresolved) ---
    "BHB42831": PvtEnvelope(
        name="BHB42831",
        freq_min=585,
        freq_max=675,
        volt_min=1530,
        volt_max=1600,
        voltage_fixed=False,
        mix_levels_supported=False,
        requires_apw12_plus=None,
        inverted_curve=False,
        chain_count=4,
        asics_per_chain=88,
        grade=True,
        levels=_BHB42831_LEVELS,
    ),
    # --- Fixed-voltage preset (PSU binding unresolved) ---
    # voltage_fixed=True → autotuner MUST short-circuit voltage_search
    # per. 3 chains (NOT 4),
    # 84 ASICs/chain. grade_support=False (no per-chip binning at fixed V).
    "BHB42803": PvtEnvelope(
        name="BHB42803",
        freq_min=585,
        freq_max=675,
        volt_min=1530,
        volt_max=1530,
        voltage_fixed=True,
        mix_levels_supported=False,
        requires_apw12_plus=None,
        inverted_curve=False,
        chain_count=3,
        asics_per_chain=84,
        grade=False,
        levels=_BHB42803_LEVELS,
    ),
    # --- Mid-band mixable family ---
    # mix_levels=True per topol.conf; W13 ships symmetric-only dispatch
    # (``[freq; chain_count]``). Per-chain asymmetric dispatch deferred
    # to W14+.
    "BHB42611": PvtEnvelope(
        name="BHB42611",
        freq_min=610,
        freq_max=670,
        volt_min=1320,
        volt_max=1380,
        voltage_fixed=False,
        mix_levels_supported=True,
        requires_apw12_plus=False,
        inverted_curve=False,
        chain_count=4,
        asics_per_chain=120,
        grade=True,
        levels=_BHB42611_LEVELS,
    ),
    # --- Efficiency-optimised family ---
    # Lowest voltage floor in the BHB42xxx line (1220-1260 mV) per
    # pvt_tables.h PVT_LEVELS_BHB42701.
    "BHB42701": PvtEnvelope(
        name="BHB42701",
        freq_min=500,
        freq_max=575,
        volt_min=1220,
        volt_max=1260,
        voltage_fixed=False,
        mix_levels_supported=False,
        requires_apw12_plus=None,
        inverted_curve=False,
        chain_count=4,
        asics_per_chain=108,
        grade=True,
        levels=_BHB42701_LEVELS,
    ),
    # --- Low-power salvage family ---
    # inverted_curve=True → freq↓ implies volt↑. Autotuner heuristics
    # MUST consult this flag before walking the freq/voltage table per
    # .
    "BHB42841": PvtEnvelope(
        name="BHB42841",
        freq_min=410,
        freq_max=475,
        volt_min=1360,
        volt_max=1480,
        voltage_fixed=False,
        mix_levels_supported=False,
        requires_apw12_plus=None,
        inverted_curve=True,
        chain_count=4,
        asics_per_chain=126,
        grade=True,
        levels=_BHB42841_LEVELS,
    ),
}


# ---------------------------------------------------------------------------
# Lookup API
# ---------------------------------------------------------------------------


def get_envelope(sku: str, *, fallback_to_default: bool = True) -> PvtEnvelope:
    """Look up a PVT envelope by BHB42xxx SKU string.

    Strips known control-board prefixes (``CVCtrl_`` / ``BBCtrl_`` /
    ``AMLCtrl_``) before lookup so ``/etc/subtype`` strings resolve.

    When the SKU is unrecognised and ``fallback_to_default=True``
    (default), returns the BHB42601 envelope mirroring the C-side
    ``PVT_FALLBACK`` (pvt_tables.h:303-318). Pass
    ``fallback_to_default=False`` to raise ``KeyError`` instead — useful
    for strict validators that need to flag unknown SKUs.
    """
    canonical = sku
    for prefix in ("CVCtrl_", "BBCtrl_", "AMLCtrl_"):
        if canonical.startswith(prefix):
            canonical = canonical[len(prefix):]
            break

    env = PVT_ENVELOPES.get(canonical)
    if env is not None:
        return env
    if not fallback_to_default:
        raise KeyError(f"Unknown BHB42xxx SKU: {sku}")
    # PVT_FALLBACK mirrors BHB42601 per pvt_tables.h:303-318.
    return PVT_ENVELOPES["BHB42601"]


def all_skus() -> tuple[str, ...]:
    """Return the canonical 15-SKU list ordered by family for catalog use."""
    return tuple(PVT_ENVELOPES.keys())


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ValidationResult:
    """Structured validation outcome for ``dcent pvt validate``."""

    sku: str
    freq_mhz: int
    volt_mv: int
    envelope: PvtEnvelope
    freq_ok: bool
    volt_ok: bool
    detail: Optional[str] = None
    # S5-3: True when `sku` was not a recognised envelope (only the BHB42601
    # fallback was available, for display). An unknown SKU can never PASS.
    unknown_sku: bool = False

    @property
    def passed(self) -> bool:
        return self.freq_ok and self.volt_ok and not self.unknown_sku


def validate(sku: str, freq_mhz: int, volt_mv: int) -> ValidationResult:
    """Validate a (freq, volt) point against the SKU's envelope.

    Local-only; never contacts a miner. Returns a ``ValidationResult``
    with both axis flags so callers can render a precise failure
    message.

    Strict mode: when SKU is ``voltage_fixed`` the volt_mv must equal
    the envelope's single allowed voltage exactly. Range-based check
    (``volt_min <= volt <= volt_max``) collapses to equality when
    min == max, so no special-casing is needed at the call site.
    """
    # S5-3: use the lookup's OWN known-logic (KeyError on an unrecognised SKU)
    # rather than silently accepting the BHB42601 fallback. A `pvt validate`
    # against an unknown/mistyped SKU must NOT print PASS — a low-ceiling board
    # (e.g. BHB42701, max 1260 mV) would otherwise pass a voltage 70+ mV over its
    # real limit. Fail closed with an explicit qualifier; the fallback envelope is
    # returned for display/reference only, and `unknown_sku` forces `passed=False`.
    try:
        env = get_envelope(sku, fallback_to_default=False)
    except KeyError:
        env = get_envelope(sku, fallback_to_default=True)
        return ValidationResult(
            sku=sku,
            freq_mhz=freq_mhz,
            volt_mv=volt_mv,
            envelope=env,
            freq_ok=False,
            volt_ok=False,
            detail=(
                f"UNKNOWN SKU '{sku}': not validated against a real envelope "
                f"(BHB42601 fallback shown for reference only). Known SKUs: "
                f"{', '.join(all_skus())}"
            ),
            unknown_sku=True,
        )

    freq_ok = env.freq_in_envelope(freq_mhz)
    volt_ok = env.volt_in_envelope(volt_mv)

    detail: Optional[str] = None
    if not freq_ok and not volt_ok:
        detail = (
            f"freq {freq_mhz} MHz outside [{env.freq_min}, {env.freq_max}] "
            f"AND volt {volt_mv} mV outside [{env.volt_min}, {env.volt_max}]"
        )
    elif not freq_ok:
        detail = (
            f"freq {freq_mhz} MHz outside envelope "
            f"[{env.freq_min}, {env.freq_max}] MHz"
        )
    elif not volt_ok:
        if env.voltage_fixed:
            detail = (
                f"volt {volt_mv} mV != fixed-V SKU envelope "
                f"{env.volt_min} mV (BHB42803 is single-voltage and "
                "skips DVS)"
            )
        else:
            detail = (
                f"volt {volt_mv} mV outside envelope "
                f"[{env.volt_min}, {env.volt_max}] mV"
            )

    return ValidationResult(
        sku=sku,
        freq_mhz=freq_mhz,
        volt_mv=volt_mv,
        envelope=env,
        freq_ok=freq_ok,
        volt_ok=volt_ok,
        detail=detail,
    )
