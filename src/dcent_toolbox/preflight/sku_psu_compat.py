# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SKU x PSU-class compatibility preflight (W13.B7, 2026-05-10).

Wave-13 EE+Thermal converged finding: BHB42xxx high-bin SKUs
(BHB42801 / 42811 / 42821 / 42831 / 42803) run at 1530-1600 mV /
615-675 MHz / 88 ASICs x 4 chains, drawing ~4000 W+ at the wall.
The W11.2 ``psu_apw12_smbus`` driver tops out at the standard APW12
power envelope (~3000 W); only the W11.4 ``psu_apw12_plus`` driver
(register-based, S21/S21 Pro/S21 XP) handles the 4000 W+ envelope.

Mismatch == brown-out at the 12 V rail: the SMBus PSU asserts CV/CC
fault, ASIC supply collapses, BM1362 chains lose UART RX, the daemon
sees zero nonces and falls back into thermal recovery while the wall
power keeps climbing. Chronic mismatch can melt the AWG12 PCIe pigtail
and the connector lugs on the splitter board.

This gate is host-side and ``device_contact: none`` — it consumes the
SKU + PSU classification produced by the existing ``GATHER_STATE``
preflight (EEPROM probe + topol.conf parse) and returns
``PreflightCheck`` rows on the same severity ladder as
``preflight.circuit_profile``. Override:
``--accept-sku-psu-mismatch`` (lab/research only, parallel to
``--accept-degraded-hardware`` / ``--accept-breaker-risk``).

Cross-references:

- RE_DELIVERABLES/RE_DELIVERABLES/` —
  topol.conf ``"version": [113, 114, 116, 117, 118, 119]`` is the
  APW12 SMBus FW range. APW12+ ships disjoint FW IDs (W11.4 catalog).
- ``RE_DELIVERABLES/RE_DELIVERABLES/levels_json_pvt_validation.md`` —
  per-SKU PVT envelopes confirming the 4000 W+ class.
- Memory rules (W13.A) and
   (W13.A2).
- Memory rule —
  both PSUs sit at I²C 0x10; gate on Pic1704Authorized vs dsPIC marker
  rather than I²C address.

The classifier is intentionally *strict on known-bad*: when the SKU
is unknown we emit a single INFO row and return so install can
proceed. But a *positively*-classified high-bin BHB428xx SKU whose
PSU class cannot be verified now FAILS CLOSED (BLOCKER) rather than
merely warning — an unverifiable PSU could be an under-rated APW12
SMBus / am2 dsPIC that browns out the rail, and that is a P0
voltage/power-safety risk (CE-223). A known-good pairing (high-bin +
APW12+) is never blocked, and an unknown SKU never blocks. The
``--accept-sku-psu-mismatch`` override (operator owns the rail)
downgrades every high-bin fail-closed case, unknown PSU included, to
a WARNING.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable, Optional

from dcent_toolbox.core.preflight import MinerState, PreflightCheck, Severity


# ---------------------------------------------------------------------------
# SKU classification
# ---------------------------------------------------------------------------


class SkuClass(str, Enum):
    """High-level SKU envelope class.

    HIGH_BIN_4000W   — BHB428xx high-bin family (BM1362, S19j Pro Hyd /
                       S19 XP+ Hydro / similar 4000 W+ wall draw).
    STANDARD_3250W   — BHB42601 / 42611 mid-bin (S19j Pro / S19j Pro+).
    LEGACY_2200W     — BHB561xx and earlier; not relevant to this gate
                       but enumerated so the classifier can return a
                       meaningful label.
    UNKNOWN          — EEPROM unreadable / preamble unrecognised /
                       SKU string not in our table.
    """

    HIGH_BIN_4000W = "high_bin_4000w"
    STANDARD_3250W = "standard_3250w"
    LEGACY_2200W = "legacy_2200w"
    UNKNOWN = "unknown"


# Canonical high-bin BHB428xx family. Per W13.A2 memory rule + R4
# levels_json_pvt_validation.md: these SKUs run 1530-1600 mV and
# require APW12+ (register-based) PSU. SMBus APW12 cannot deliver
# the rail current at the high-bin V/F/A point.
HIGH_BIN_SKUS: frozenset[str] = frozenset(
    {
        "BHB42801",
        "BHB42803",
        "BHB42811",
        "BHB42821",
        "BHB42831",
    }
)

# Standard mid-bin BHB426xx family — APW12 SMBus is correct here.
# APW12+ on these is over-provisioned (warns) but not dangerous.
STANDARD_BIN_SKUS: frozenset[str] = frozenset(
    {
        "BHB42601",
        "BHB42611",
    }
)

# Legacy BHB561xx (S19K Pro NoPic / S19 XP), enumerated for completeness.
LEGACY_BIN_SKUS: frozenset[str] = frozenset(
    {
        "BHB56902",
        "BHB56903",
    }
)


def _normalise_sku(raw: Optional[str]) -> str:
    if not raw:
        return ""
    upper = raw.strip().upper()
    # Strip common /etc/subtype prefixes ("CVCtrl_BHB42801",
    # "BBCtrl_BHB42801", "AMLCtrl_BHB42801").
    for prefix in ("CVCTRL_", "BBCTRL_", "AMLCTRL_"):
        if upper.startswith(prefix):
            upper = upper[len(prefix) :]
            break
    return upper


def classify_sku(raw_sku: Optional[str]) -> SkuClass:
    """Classify a hashboard SKU string into a power envelope class."""
    sku = _normalise_sku(raw_sku)
    if not sku:
        return SkuClass.UNKNOWN
    if sku in HIGH_BIN_SKUS:
        return SkuClass.HIGH_BIN_4000W
    if sku in STANDARD_BIN_SKUS:
        return SkuClass.STANDARD_3250W
    if sku in LEGACY_BIN_SKUS:
        return SkuClass.LEGACY_2200W
    return SkuClass.UNKNOWN


# ---------------------------------------------------------------------------
# PSU classification
# ---------------------------------------------------------------------------


class PsuClass(str, Enum):
    """High-level PSU class.

    APW12_SMBUS  — Standard APW12 opcode-based SMBus driver (W11.2,
                   ~3000 W envelope). topol.conf ``"version"``
                   includes one of {0x71..0x77}.
    APW12_PLUS   — APW12+ register-based driver (W11.4, 4000 W+).
                   topol.conf ``"version"`` includes APW12+ FW IDs.
    DSPIC_AM2    — Apw121215a (am2 dsPIC, S19/S19j Pro Zynq, 0x81/0x83
                   opcodes). Distinct PSU at the same I²C 0x10 slot;
                   gated on dsPIC marker.
    UNKNOWN      — topol.conf missing / not parsed / FW ID outside
                   known catalogs.
    """

    APW12_SMBUS = "apw12_smbus"
    APW12_PLUS = "apw12_plus"
    DSPIC_AM2 = "dspic_am2"
    UNKNOWN = "unknown"


# topol.conf ``"version"`` arrays per memory rules + RE deliverables.
# APW12 SMBus FW range from §4.1
# (decimal 113..119 == 0x71..0x77). APW12+ FW IDs from W11.4 catalog
#. Apw121215a am2 dsPIC FW
# IDs from (0x82/0x89/0x8A whitelisted
# production; 0x86 is the corruption / bootloader echo state).
APW12_SMBUS_FW_VERSIONS: frozenset[int] = frozenset(
    {0x71, 0x72, 0x74, 0x75, 0x76, 0x77}
)
APW12_PLUS_FW_VERSIONS: frozenset[int] = frozenset(
    # APW12+ catalog: distinct FW namespace from APW12 SMBus. These
    # IDs come from W11.4.
    # Conservative subset — extend as additional fleet units land.
    {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}
)
APW121215A_FW_VERSIONS: frozenset[int] = frozenset(
    # am2 Zynq dsPIC PSU. 0x86 explicitly listed as corruption state
    # — surfaced separately by the dsPIC fw=0x86 preflight, not here.
    {0x82, 0x89, 0x8A}
)


def classify_psu_from_versions(versions: Iterable[int]) -> PsuClass:
    """Classify PSU class from a topol.conf ``"version"`` array.

    The array is the union of all FW IDs the running bmminer / dcentrald
    will accept. We pick the most-specific match (APW12+ > APW12 SMBus >
    dsPIC) so that a unit which has been re-flashed from APW12 to APW12+
    (or vice versa) classifies on the *currently-installed* firmware.
    """
    version_set = {int(v) & 0xFF for v in versions if v is not None}
    if not version_set:
        return PsuClass.UNKNOWN
    if version_set & APW12_PLUS_FW_VERSIONS:
        return PsuClass.APW12_PLUS
    if version_set & APW12_SMBUS_FW_VERSIONS:
        return PsuClass.APW12_SMBUS
    if version_set & APW121215A_FW_VERSIONS:
        return PsuClass.DSPIC_AM2
    return PsuClass.UNKNOWN


# ---------------------------------------------------------------------------
# State extraction (host-side; consumes existing GATHER_STATE output)
# ---------------------------------------------------------------------------


@dataclass
class SkuPsuFacts:
    """Resolved SKU + PSU facts for the current target.

    Either ``sku_raw`` or ``psu_versions`` may be empty if the source
    of truth (EEPROM / topol.conf) is missing. The compatibility check
    treats those as ``UNKNOWN`` and returns a single INFO row.
    """

    sku_raw: str = ""
    sku_class: SkuClass = SkuClass.UNKNOWN
    psu_versions: tuple[int, ...] = ()
    psu_class: PsuClass = PsuClass.UNKNOWN
    source: str = ""  # "miner_state" / "topol_conf" / "explicit"


def _extract_sku_from_state(state: MinerState) -> str:
    """Best-effort SKU string from existing GATHER_STATE fields.

    Order of preference:
      1. ``state.bosminer_detected_model`` — most reliable when running
         on a BraiinsOS+ unit (auto-decoded from the AES x21 EEPROM).
         We bridge the friendly model string to a SKU hint.
      2. ``state.bosminer_toml_model``.
      3. ``state.model`` (``/config/CONF_MINER_TYPE``).
      4. EEPROM probe heads — first hashboard with a matching preamble.

    The EEPROM-probe path doesn't directly expose the BHB SKU string
    (the SKU lives deeper in the encrypted payload), so for now we
    only emit a SKU when one of the bosminer hints provides it. The
    classifier is conservative about UNKNOWN.
    """
    candidates: list[str] = []
    for raw in (
        state.bosminer_detected_model,
        state.bosminer_toml_model,
        state.model,
    ):
        if raw:
            candidates.append(raw)

    # Heuristic: bosminer model strings sometimes embed the BHB SKU
    # directly (e.g. "Antminer S19j Pro+ BHB42801"). When they don't,
    # we fall through to UNKNOWN.
    for raw in candidates:
        upper = raw.upper()
        for token in upper.replace(",", " ").split():
            if token.startswith("BHB") and len(token) >= 8:
                return token
    return ""


def parse_topol_conf_versions(topol_conf_text: str) -> list[int]:
    """Pull the ``power.version`` array out of topol.conf text.

    Lenient parser — topol.conf is JSON-ish but bmminer accepts trailing
    commas + comments. We extract the integer literals between
    ``"version": [`` and ``]``. Returns an empty list when the array is
    absent or malformed.
    """
    if not topol_conf_text:
        return []
    text = topol_conf_text
    needle = '"version"'
    idx = text.find(needle)
    if idx < 0:
        return []
    # Skip whitespace + colon
    cursor = idx + len(needle)
    while cursor < len(text) and text[cursor] in " \t:\n\r":
        cursor += 1
    if cursor >= len(text) or text[cursor] != "[":
        return []
    end = text.find("]", cursor)
    if end < 0:
        return []
    inside = text[cursor + 1 : end]
    versions: list[int] = []
    for tok in inside.replace(",", " ").split():
        tok = tok.strip()
        if not tok:
            continue
        try:
            if tok.lower().startswith("0x"):
                versions.append(int(tok, 16))
            else:
                versions.append(int(tok))
        except ValueError:
            continue
    return versions


def resolve_sku_psu_facts(
    state: MinerState,
    topol_conf_text: str = "",
    explicit_sku: Optional[str] = None,
    explicit_psu_versions: Optional[Iterable[int]] = None,
) -> SkuPsuFacts:
    """Resolve SKU + PSU class from MinerState (+ optional explicit overrides).

    Explicit overrides win — useful for unit tests and for the
    ``--sku-hint`` / ``--psu-hint`` operator flags (not yet wired).
    """
    if explicit_sku is not None or explicit_psu_versions is not None:
        sku_raw = explicit_sku or ""
        versions = (
            tuple(int(v) for v in explicit_psu_versions)
            if explicit_psu_versions is not None
            else ()
        )
        return SkuPsuFacts(
            sku_raw=sku_raw,
            sku_class=classify_sku(sku_raw),
            psu_versions=versions,
            psu_class=classify_psu_from_versions(versions),
            source="explicit",
        )

    sku_raw = _extract_sku_from_state(state)
    versions_list = parse_topol_conf_versions(topol_conf_text)
    return SkuPsuFacts(
        sku_raw=sku_raw,
        sku_class=classify_sku(sku_raw),
        psu_versions=tuple(versions_list),
        psu_class=classify_psu_from_versions(versions_list),
        source="miner_state+topol_conf",
    )


# ---------------------------------------------------------------------------
# Compatibility check (the actual gate)
# ---------------------------------------------------------------------------


def verify_sku_psu_compatibility(
    facts: SkuPsuFacts,
    accept_sku_psu_mismatch: bool = False,
) -> list[PreflightCheck]:
    """Produce SKU x PSU compatibility preflight checks.

    Behavior matrix:

      SKU                 | PSU                 | Default       | Override
      --------------------+---------------------+---------------+-----------
      HIGH_BIN_4000W      | APW12_SMBUS         | BLOCKER       | WARNING
      HIGH_BIN_4000W      | APW12_PLUS          | INFO          | INFO
      HIGH_BIN_4000W      | DSPIC_AM2           | BLOCKER       | WARNING
      HIGH_BIN_4000W      | UNKNOWN             | BLOCKER       | WARNING
      STANDARD_3250W      | APW12_SMBUS         | INFO          | INFO
      STANDARD_3250W      | APW12_PLUS          | WARNING (over-prov)
      STANDARD_3250W      | DSPIC_AM2           | INFO          | INFO
      STANDARD_3250W      | UNKNOWN             | INFO          | INFO
      LEGACY_2200W        | *                   | INFO          | INFO
      UNKNOWN             | *                   | INFO          | INFO

    The ``--accept-sku-psu-mismatch`` override downgrades the
    HIGH_BIN_4000W BLOCKERs — including the fail-closed UNKNOWN-PSU
    case — to WARNING. The over-provisioning WARNING is informational
    regardless.
    """
    out: list[PreflightCheck] = []

    sku = facts.sku_class
    psu = facts.psu_class

    # No SKU detected -> single INFO row, do not block.
    if sku == SkuClass.UNKNOWN and not facts.sku_raw:
        out.append(
            PreflightCheck(
                Severity.INFO,
                "SKU x PSU compatibility skipped",
                "No hashboard SKU surfaced by GATHER_STATE "
                "(bosminer not running / EEPROM not decoded). Gate is "
                "informational only — re-run after a successful boot "
                "or supply --sku-hint.",
            )
        )
        return out

    if sku == SkuClass.UNKNOWN:
        out.append(
            PreflightCheck(
                Severity.INFO,
                "SKU x PSU compatibility (unknown SKU)",
                f"Hashboard SKU {facts.sku_raw!r} not in compatibility "
                f"table. PSU classified as {psu.value}. Gate is "
                f"informational only.",
            )
        )
        return out

    # --- HIGH_BIN_4000W gate ----------------------------------------------
    if sku == SkuClass.HIGH_BIN_4000W:
        if psu == PsuClass.APW12_PLUS:
            out.append(
                PreflightCheck(
                    Severity.INFO,
                    "SKU x PSU compatibility OK (high-bin)",
                    f"{facts.sku_raw} (high-bin BHB428xx, ~4000 W+ "
                    f"envelope) paired with APW12+ register-protocol "
                    f"PSU. Compatible.",
                )
            )
            return out
        if psu in (PsuClass.APW12_SMBUS, PsuClass.DSPIC_AM2):
            psu_label = "APW12 SMBus (~3000 W envelope)" if psu == PsuClass.APW12_SMBUS else "Apw121215a am2 dsPIC PSU"
            detail = (
                f"{facts.sku_raw} is a high-bin BHB428xx hashboard "
                f"(1530-1600 mV, 615-675 MHz, ~4000 W+ wall draw) "
                f"paired with {psu_label}. The SMBus / am2 dsPIC PSU "
                f"cannot sustain the high-bin rail current — install "
                f"would brown-out the 12 V rail at first heavy load, "
                f"crash chains, and risk melting the AWG12 pigtail / "
                f"splitter board. Required PSU class: APW12+ "
                f"(register protocol, W11.4 driver). "
                f"Override (lab/research only): "
                f"--accept-sku-psu-mismatch."
            )
            if accept_sku_psu_mismatch:
                out.append(
                    PreflightCheck(
                        Severity.WARNING,
                        f"OVERRIDDEN: SKU x PSU mismatch ({facts.sku_raw} on {psu_label})",
                        f"--accept-sku-psu-mismatch acknowledged. {detail}",
                    )
                )
            else:
                out.append(
                    PreflightCheck(
                        Severity.BLOCKER,
                        f"SKU x PSU mismatch ({facts.sku_raw} on {psu_label})",
                        detail,
                    )
                )
            return out
        # PSU UNKNOWN with high-bin SKU -> FAIL CLOSED by DEFAULT.
        # A positively-classified high-bin BHB428xx board whose PSU
        # class cannot be proven from topol.conf must not be flashed
        # without an explicit operator acknowledgement: we cannot rule
        # out an under-rated APW12 SMBus / am2 dsPIC PSU that would
        # brown out the 12 V rail. The existing --accept-sku-psu-mismatch
        # override (operator owns the rail) downgrades this to a WARNING.
        detail = (
            f"{facts.sku_raw} is a high-bin BHB428xx hashboard "
            f"(1530-1600 mV, 615-675 MHz, ~4000 W+ wall draw); PSU "
            f"class could not be determined from topol.conf. Refusing "
            f"to flash a high-bin SKU onto an unverified PSU — an "
            f"APW12 SMBus (~3000 W) or am2 dsPIC PSU would brown out "
            f"the 12 V rail at first heavy load, crash the chains, and "
            f"risk melting the AWG12 pigtail / splitter board. Required "
            f"PSU class: APW12+ (register protocol, W11.4 driver); "
            f"confirm it before flashing. Override (lab/research only): "
            f"--accept-sku-psu-mismatch."
        )
        if accept_sku_psu_mismatch:
            out.append(
                PreflightCheck(
                    Severity.WARNING,
                    f"OVERRIDDEN: SKU x PSU compatibility unverified ({facts.sku_raw})",
                    f"--accept-sku-psu-mismatch acknowledged. {detail}",
                )
            )
        else:
            out.append(
                PreflightCheck(
                    Severity.BLOCKER,
                    f"SKU x PSU compatibility unverified ({facts.sku_raw})",
                    detail,
                )
            )
        return out

    # --- STANDARD_3250W gate ---------------------------------------------
    if sku == SkuClass.STANDARD_3250W:
        if psu == PsuClass.APW12_PLUS:
            # Over-provisioned but safe.
            out.append(
                PreflightCheck(
                    Severity.WARNING,
                    f"SKU x PSU over-provisioned ({facts.sku_raw} on APW12+)",
                    f"{facts.sku_raw} is a standard BHB426xx hashboard "
                    f"(~3250 W envelope) paired with APW12+ "
                    f"(~4000 W+). Not dangerous — PSU has headroom "
                    f"— but you're paying for capacity you can't use. "
                    f"Consider re-tasking the APW12+ to a high-bin "
                    f"chassis.",
                )
            )
            return out
        # APW12 SMBus / dsPIC am2 / UNKNOWN -> all OK for standard SKU.
        out.append(
            PreflightCheck(
                Severity.INFO,
                "SKU x PSU compatibility OK (standard)",
                f"{facts.sku_raw} (standard BHB426xx) paired with "
                f"{psu.value}. Compatible.",
            )
        )
        return out

    # --- LEGACY_2200W ------------------------------------------------------
    if sku == SkuClass.LEGACY_2200W:
        out.append(
            PreflightCheck(
                Severity.INFO,
                "SKU x PSU compatibility OK (legacy)",
                f"{facts.sku_raw} (legacy BHB561xx, ~2200 W) paired "
                f"with {psu.value}. Compatible.",
            )
        )
        return out

    # Defensive default — should be unreachable.
    out.append(
        PreflightCheck(
            Severity.INFO,
            "SKU x PSU compatibility (no rule matched)",
            f"sku_class={sku.value} psu_class={psu.value} "
            f"sku_raw={facts.sku_raw!r}",
        )
    )
    return out


__all__ = [
    "APW12_PLUS_FW_VERSIONS",
    "APW12_SMBUS_FW_VERSIONS",
    "APW121215A_FW_VERSIONS",
    "HIGH_BIN_SKUS",
    "LEGACY_BIN_SKUS",
    "PsuClass",
    "STANDARD_BIN_SKUS",
    "SkuClass",
    "SkuPsuFacts",
    "classify_psu_from_versions",
    "classify_sku",
    "parse_topol_conf_versions",
    "resolve_sku_psu_facts",
    "verify_sku_psu_compatibility",
]
