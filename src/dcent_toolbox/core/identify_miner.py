# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent identify`` — "Which Antminer do I have?" for a first-touch user.

The C12 lane answered *"is MY miner supported?"* for people who already know
the model (``dcent preflight --model``). This module answers the question one
step earlier: the user has a box with a sticker (or a web UI) and does not
know what board target it is. A short question walk — cooling, series from
the sticker, model string, control-board family, hashboard count — maps the
answers to candidates from the enablement matrix and authenticated stock boot
inputs, with the install-route catalog supplying any generated support tier.

Honesty contract
----------------
* Registry tiers come from ``support_tier_for`` verbatim. An exact controller
  known from authenticated stock boot inputs can appear without a support
  tier. Its next step points to local artifact preparation.
* Marketing labels (``pretty_model``) are derived mechanically from the
  registry board-target keys and labelled as such — they are recognition
  aids, not claims.
* The hashboard-count answer NEVER filters candidates. DCENT_OS support is
  keyed on the control board, not the board count; the count is used only
  for a recognition hint (a small, clearly-marked table of well-known
  public hardware facts). An answer that contradicts the registry (e.g.
  "hydro" + "S17 generation") produces a plain-language conflict report,
  never a crash and never a guessed target.

The decision tree is pure: no network, no filesystem beyond the bundled
generated data (already loaded by other modules). The interactive walk is
driven through an injected ``ask`` callable so tests script it end to end;
``--answers cooling=air,series=s19`` is the non-interactive form.
"""

from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Sequence

from dcent_toolbox.core.install_preflight import (
    TIER_PLAIN,
    load_route_catalog,
    support_tier_for,
)
from dcent_toolbox.core.s21_variant_identity import exact_s21_variant_target
from dcent_toolbox.core.zynq_stock_boot_inputs import S21E_HYDRO

__all__ = [
    "ANSWER_KEYS",
    "COOLING_CHOICES",
    "SERIES_CHOICES",
    "CONTROL_BOARD_CHOICES",
    "HASHBOARD_CHOICES",
    "IdentifyCandidate",
    "IdentifyResult",
    "core_model_name",
    "parse_answers",
    "iter_registry_candidates",
    "identify_from_answers",
    "suggest_next_step",
    "run_interactive",
]

# ── answer vocabulary ────────────────────────────────────────────────────────

ANSWER_KEYS = ("cooling", "series", "control_board", "model", "hashboards")

COOLING_CHOICES = ("air", "hydro", "immersion", "unsure")
SERIES_CHOICES = ("s9-generation", "s17-generation", "s19-generation", "s21-generation", "s23-generation", "unsure")
CONTROL_BOARD_CHOICES = ("xilinx", "amlogic", "beaglebone", "cvitek", "stm32", "unsure")
HASHBOARD_CHOICES = ("1", "2", "3", "unsure")

# Registry control-board family key -> (answer key, plain label).
# The family values are the generated enablement-matrix ``family`` field.
_PLATFORM_BY_FAMILY = {
    "zynq": ("xilinx", "Xilinx Zynq (the standard Bitmain control board)"),
    "amlogic": ("amlogic", "Amlogic"),
    "beaglebone": ("beaglebone", "BeagleBone (BB)"),
    "cvitek": ("cvitek", "CVitek CV1835"),
    "stm32mp15": ("stm32", "STM32 (BCB100)"),
}

SERIES_LABELS = {
    "s9-generation": "S9 generation (2016–2018: S9/S9i/S9j/S9 SE/S9k/S9d/T9/T9+/R4/S11/S15/T15)",
    "s17-generation": "S17 generation (2019: S17/S17+/S17e/S17 Pro/T17/T17+/T17e)",
    "s19-generation": "S19 generation (2020–2022: S19/S19 Pro/S19+/S19a/S19j/S19j Pro/S19k/S19 XP/T19…)",
    "s21-generation": "S21 generation (2022+: S21/S21+/S21++/S21 Pro/S21 Pro+/S21 XP/T21/U3)",
    "s23-generation": "S23 generation (S23, S23 Hyd., S23 XP Hyd., S23e U2H, U3S23H)",
}

# Recognition hints ONLY (never filter, never an install claim): well-known
# public hashboard counts used to help a user recognise their model.
_HASHBOARD_HINTS = {
    "s9-generation": 3,
    "s17-generation": 3,
    "s19-generation": 3,
    "s21-generation": 3,
    "s23-generation": 3,
}


class AnswersError(ValueError):
    """Raised by :func:`parse_answers` on unknown keys/values — the CLI turns
    this into an argparse-style error listing the valid vocabulary."""


def parse_answers(raw: str) -> dict[str, str]:
    """Parse ``cooling=air,series=s19,model=S19j Pro`` into an answers dict.

    Values may contain spaces (split on commas, then the FIRST ``=``);
    unknown keys or values raise :class:`AnswersError` naming the valid
    vocabulary — never a silent drop.
    """
    out: dict[str, str] = {}
    for chunk in (raw or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            raise AnswersError(
                f"answer {chunk!r} is not key=value (use e.g. series=s19); "
                f"valid keys: {', '.join(ANSWER_KEYS)}"
            )
        key, _, value = chunk.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if key not in ANSWER_KEYS:
            raise AnswersError(
                f"unknown answer key {key!r}; valid keys: {', '.join(ANSWER_KEYS)}"
            )
        if key == "model":
            if not value:
                raise AnswersError("model= needs a value (or omit the key)")
            out[key] = value
            continue
        vocab = {
            "cooling": COOLING_CHOICES,
            "series": SERIES_CHOICES,
            "control_board": CONTROL_BOARD_CHOICES,
            "hashboards": HASHBOARD_CHOICES,
        }[key]
        value_l = value.lower()
        if value_l not in vocab:
            raise AnswersError(
                f"unknown {key}={value!r}; valid values: {', '.join(vocab)}"
            )
        out[key] = value_l
    return out


# ── registry candidate model ─────────────────────────────────────────────────


@dataclass
class IdentifyCandidate:
    """One board identity the answers could point at."""

    board_target: str
    pretty_model: str = ""
    generation: str = ""          # SERIES_CHOICES key
    cooling: str = ""             # air / hydro / immersion
    control_board: str = ""       # CONTROL_BOARD_CHOICES key
    platform_label: str = ""
    tier: str = ""                # INSTALLABLE / ENGINE-BETA / MANAGEMENT-ONLY
    score: int = 0
    evidence_route_kind: str = ""

    @property
    def support_label(self) -> str:
        return "Stock boot inputs" if self.evidence_route_kind else self.tier

    def to_dict(self) -> dict[str, Any]:
        data = {
            "board_target": self.board_target,
            "pretty_model": self.pretty_model,
            "generation": self.generation,
            "cooling": self.cooling,
            "control_board": self.control_board,
            "platform_label": self.platform_label,
            "support_tier": self.tier,
            "tier_plain": TIER_PLAIN.get(self.tier, ""),
            "score": self.score,
        }
        if self.evidence_route_kind:
            data["evidence_route_kind"] = self.evidence_route_kind
            data["next_step"] = suggest_next_step(self)
        return data


@dataclass
class IdentifyResult:
    """Outcome of a question walk — candidates, or a conflict explanation."""

    answers: dict[str, str] = field(default_factory=dict)
    candidates: list[IdentifyCandidate] = field(default_factory=list)
    confidence: str = "low"       # low / medium / high
    conflict: str = ""            # non-empty when no candidate survived
    hashboard_note: str = ""      # recognition hint (never a filter)
    hard_filter_count: int = 0

    @property
    def ok(self) -> bool:
        return bool(self.candidates)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "dcent-identify/1",
            "answers": self.answers,
            "confidence": self.confidence,
            "conflict": self.conflict,
            "hashboard_note": self.hashboard_note,
            "candidates": [c.to_dict() for c in self.candidates],
        }


# ── row attribute derivation (from the registry key itself) ─────────────────


def _generation_for(board_target: str) -> str:
    t = board_target.lower()
    if t.startswith("am1-"):
        return "s9-generation"
    if "s23" in t or "u3s23h" in t:
        return "s23-generation"
    if t.startswith(("am2-s17", "am2-t17")):
        return "s17-generation"
    if "s21" in t or "u3s21" in t or t.endswith("-t21") or "t21" in t:
        return "s21-generation"
    if "s19" in t or "s19j" in t or "t19" in t or "u3s19" in t:
        return "s19-generation"
    if t.startswith(("am3-bb", "bcb100")):
        return "s19-generation"
    return ""


_S23_HYDRO_MODEL_LABELS = {
    "amlogic-s23": "S23 Hydro",
    "amlogic-u3s23h": "U3S23H",
}
_S23_STICKER_TARGETS = {
    "s23hyd": "amlogic-s23",
    "s23hydro": "amlogic-s23",
    "u3s23h": "amlogic-u3s23h",
}
_S23_AIR_PRODUCT = ("Antminer S23", "air-cooled", "00720250623222457867dpo2fjA606C2")
_S23_XP_HYDRO_PRODUCT = ("Antminer S23 XP Hyd.", "hydro-cooled", "00720260907175416377BcFLqXWu06D6")
_S23_OEM_PRODUCT_LABELS = {
    "s23": _S23_AIR_PRODUCT,
    "s23air": _S23_AIR_PRODUCT,
    "s23xphyd": _S23_XP_HYDRO_PRODUCT,
    "s23xphydro": _S23_XP_HYDRO_PRODUCT,
}


def _cooling_for(board_target: str) -> str:
    t = board_target.lower()
    # These registered products use compact names on their Bitmain labels.
    if t in _S23_HYDRO_MODEL_LABELS:
        return "hydro"
    if "hydro" in t:
        return "hydro"
    if "imm" in t:
        return "immersion"
    return "air"


_PRETTY_OVERRIDES = {
    "am1-s9se": "S9 SE",
    "am1-s9-hydro": "S9 Hydro",
    "am1-t9plus": "T9+",
    # Xilinx control boards across the S19j family alias onto the am2-s19j
    # target (board catalog: am2-s19jpro-zynq → am2-s19j) — the label says
    # so, because the sticker usually reads "S19j Pro".
    "am2-s19j": "S19j / S19j Pro (Xilinx)",
    "am2-s19plus": "S19+",
    "am2-s19pro": "S19 Pro",
    "am2-s19pro-hydro": "S19 Pro Hydro",
    "am2-s19pro-plus-hydro": "S19 Pro+ Hydro",
    "am2-s19xp-hydro": "S19 XP Hydro",
    # r-queue-rows lane (2026-10-13): catalog-sweep R1-R7 registrations —
    # multi-word shapes keyed explicitly per the no-guessing rule (the
    # fall-through would render three distinct hydro rows as "Hydro").
    "am2-s19xp-plus-hydro": "S19 XP+ Hydro",
    "am2-s19exp-hydro": "S19e XP Hydro",
    "am2-s19apro": "S19a Pro",
    "am2-s19proa": "S19 Pro-A",
    "am2-t19-hydro": "T19 Hydro",
    "am3-s19jplus": "S19j+",
    # s19-refresh-rows lane (2026-10-13): beyond-catalog S19 refreshes —
    # keyed explicitly (fall-through would render the bare numbers "88"/"126");
    # labels are the vendors' own display names.
    "am3-s19-88": "S19 (88)",
    "am3-s19-126": "S19 (126)",
    # silicon-rows lane (2026-10-13): R9 air row — keyed explicitly (the
    # fall-through shape is not the vendor display name "S19 XP+").
    "am3-s19xp-plus": "S19 XP+",
    "amlogic-s21imm": "S21 (immersion)",
    "am2-s19j-classic": "S19j (classic control board)",
    "am2-s17p": "S17 Pro",
    "am2-s17plus": "S17+",
    "am2-t17plus": "T17+",
    "am2-s21-hydro": "S21 Hydro",
    "am2-s21xp-hydro": "S21 XP Hydro",
    "am2-s21plus-hydro": "S21+ Hydro",
    S21E_HYDRO.target: "S21e Hydro",
    "am2-s21e-xp-hydro": "S21e XP Hydro",
    "am2-u3s21exph": "U3 (S21 XP Hydro container)",
    "am2-t19pro-hydro": "T19 Pro Hydro",
    "am3-bb": "BeagleBone control board (S19-family)",
    "am3-bb-s19jpro": "S19j Pro (BeagleBone control board)",
    "am3-s19jproa": "S19j Pro (Amlogic control board)",
    "am3-s19jproplus": "S19j Pro+ (Amlogic control board)",
    "am3-s19jpro-aml": "S19j Pro (Amlogic, lab lane)",
    "am3-s19kpro": "S19k Pro",
    "am3-s19xp": "S19 XP",
    "am3-s19jxp": "S19j XP",
    "am3-s21pro": "S21 Pro",
    "am3-s21xp": "S21 XP",
    "amlogic-s21plus": "S21+",
    "amlogic-s21proplus": "S21 Pro+",
    "amlogic-s21plusplus": "S21++",
    "amlogic-s21xpimm": "S21 XP (immersion)",
    "amlogic-s21ehydro": "S21e Hydro",
    **_S23_HYDRO_MODEL_LABELS,
    "am2-s19pro-hydro-120": "S19 Pro Hydro (120)",
    "cv1835-s19jpro": "S19j Pro (CV1835 control board)",
    "cv1835-s19kpro": "S19k Pro",
    "cv1835-s19xp": "S19 XP",
    "cv1835-s21plus-hydro": "S21+ Hydro",
    "cv1835-u3s19xph": "U3 (S19 XP Hydro container, CV1835)",
    "bcb100-s19jpro": "S19j Pro (BCB100 control board)",
}


def _pretty_model(board_target: str) -> str:
    """Mechanical, honest label derived from the registry key itself.

    Simple shapes (``s19j`` → ``S19j``) fall through to :meth:`str.capitalize`;
    every multi-word shape is keyed explicitly in ``_PRETTY_OVERRIDES`` so no
    label is ever guessed. These are recognition aids keyed on registry rows —
    not claims.
    """
    if board_target in _PRETTY_OVERRIDES:
        return _PRETTY_OVERRIDES[board_target]
    _fam, _, rest = board_target.rpartition("-")
    return rest.capitalize() if rest else board_target


def _normalize_model(s: str) -> str:
    """Sticker/web-UI normalization: case-fold, drop spaces and punctuation
    EXCEPT ``+`` (T9+ and T9 are different miners; dropping ``+`` would merge
    them into a false tie)."""
    return "".join(ch for ch in (s or "").lower() if ch.isalnum() or ch == "+")


def core_model_name(pretty: str) -> str:
    """Model name without the control-board annotation: ``S19j Pro
    (BeagleBone control board)`` → ``S19j Pro`` (annotations are context,
    not part of the model a sticker shows). Public so callers (and tests)
    can derive the sticker-form string the question walk expects."""
    return pretty.split("(")[0].strip()


def _model_specificity(candidate: IdentifyCandidate, model: str) -> tuple[bool, int]:
    """(exact, specificity) for a model-string answer.

    Known S9 and S21 variant stickers select their own board identities.
    A model shipped on multiple controllers can match each of them. Other
    inputs allow containment in either direction. Specificity ranks ``S19j
    Pro`` above ``S19j`` and ``S19`` for a full ``S19j Pro`` answer.
    """
    needle = _normalize_model(model)
    if not needle:
        return False, 0
    sticker = needle.removeprefix("bitmain").removeprefix("antminer")
    s23_target = _S23_STICKER_TARGETS.get(sticker)
    if s23_target:
        matches = candidate.board_target == s23_target
        return matches, len(needle) if matches else 0
    # Bitmain documents the air and XP Hydro products separately from these rows.
    if sticker in _S23_OEM_PRODUCT_LABELS and candidate.board_target in _S23_HYDRO_MODEL_LABELS:
        return False, 0
    if sticker in {"s21ehyd", "s21ehydro"}:
        matches = candidate.board_target in {S21E_HYDRO.target, "amlogic-s21ehydro"}
        return matches, len(needle) if matches else 0
    if sticker == _normalize_model(S21E_HYDRO.target):
        matches = candidate.board_target == S21E_HYDRO.target
        return matches, len(needle) if matches else 0
    if sticker in {"s21exphyd", "s21exphydro"}:
        matches = candidate.board_target == "am2-s21e-xp-hydro"
        return matches, len(needle) if matches else 0
    exact_variant = exact_s21_variant_target(model)
    legacy_sticker = sticker.removeprefix("am1")
    if legacy_sticker in {"s9i", "s9j", "s9k", "s9se"}:
        exact_variant = f"am1-{legacy_sticker}"
    if exact_variant:
        matches = candidate.board_target == exact_variant
        return matches, len(needle) if matches else 0
    cores = {
        _normalize_model(core_model_name(candidate.pretty_model)),
        _normalize_model(candidate.board_target),
    }
    exact = False
    best = 0
    for hay in cores:
        if not hay:
            continue
        if needle == hay:
            exact = True
            best = max(best, len(hay))
        elif needle in hay:
            best = max(best, len(needle))
        elif hay in needle:
            best = max(best, len(hay))
    return exact, best


def iter_registry_candidates(
    route_rows: Optional[dict[str, dict[str, Any]]] = None,
) -> list[IdentifyCandidate]:
    """Every registry Bitcoin Antminer row covered by the question walk.

    The generated enablement matrix supplies candidates. The walk's series
    and controller vocabulary scopes the matrix to Bitcoin Antminers.
    ``support_tier_for`` supplies each candidate's install tier.
    """
    from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix

    routes = route_rows if route_rows is not None else load_route_catalog()
    out: list[IdentifyCandidate] = []
    for row in load_enablement_matrix():
        bt = row.board_target
        generation = _generation_for(bt)
        plat_key, plat_label = _PLATFORM_BY_FAMILY.get(
            getattr(row, "family", ""), ("", "")
        )
        if not generation or not plat_key:
            continue
        out.append(
            IdentifyCandidate(
                board_target=bt,
                pretty_model=_pretty_model(bt),
                generation=generation,
                cooling=_cooling_for(bt),
                control_board=plat_key,
                platform_label=plat_label,
                tier=support_tier_for(bt, route_rows=routes),
            )
        )
    return out


def _identification_candidates() -> list[IdentifyCandidate]:
    candidates = iter_registry_candidates()
    target = S21E_HYDRO.target
    found = False
    for candidate in candidates:
        if candidate.board_target == target:
            found = True
            if not candidate.evidence_route_kind and candidate.tier == "NO-PUBLISHED-ROUTE":
                candidate.evidence_route_kind = "authenticated-stock-input-export"
    if not found:
        platform, label = _PLATFORM_BY_FAMILY["zynq"]
        candidates.append(IdentifyCandidate(
            board_target=target,
            pretty_model=_pretty_model(target),
            generation=_generation_for(target),
            cooling=_cooling_for(target),
            control_board=platform,
            platform_label=label,
            tier="NO-PUBLISHED-ROUTE",
            evidence_route_kind="authenticated-stock-input-export",
        ))
    return candidates


# ── the decision join ────────────────────────────────────────────────────────


def _row_matches(candidate: IdentifyCandidate, key: str, value: str) -> bool:
    if value == "unsure" or not value:
        return True
    if key == "cooling":
        return candidate.cooling == value
    if key == "series":
        return candidate.generation == value
    if key == "control_board":
        return candidate.control_board == value
    if key == "model":
        return _model_specificity(candidate, value)[1] > 0
    return True  # hashboards never filters (see module docstring)


def identify_from_answers(
    answers: dict[str, str],
    candidates: Optional[Sequence[IdentifyCandidate]] = None,
) -> IdentifyResult:
    """Map walked answers onto ranked registry candidates.

    Hard filters (``cooling``/``series``/``control_board``/``model``)
    eliminate; ``hashboards`` only produces a recognition note. Zero
    survivors is a *conflict report*, not an error: the message names which
    answer eliminated the last rows and what a single relaxed answer would
    have matched.
    """
    if candidates is None:
        candidates = _identification_candidates()
    pool = list(candidates)
    hard_keys_used = [
        k
        for k in ("cooling", "series", "control_board", "model")
        if answers.get(k) and answers.get(k) != "unsure"
    ]

    survivors: list[IdentifyCandidate] = []
    for cand in pool:
        if all(_row_matches(cand, k, answers.get(k, "")) for k in hard_keys_used):
            survivors.append(cand)

    result = IdentifyResult(
        answers=dict(answers),
        hard_filter_count=len(hard_keys_used),
    )

    # hashboard recognition note (never a filter, never an install claim)
    hb = answers.get("hashboards", "")
    if hb and hb != "unsure":
        gens = {c.generation for c in survivors} or {answers.get("series", "")}
        hints = {g: _HASHBOARD_HINTS.get(g) for g in gens if g in _HASHBOARD_HINTS}
        if hints and all(int(hb) != v for v in hints.values()):
            result.hashboard_note = (
                f"You said {hb} hashboard(s); full-size Antminer units of the "
                "matching generations normally have 3 — a different count can mean a "
                "compact/different model. Hashboard count does NOT change DCENT_OS "
                "support (support is keyed on the control board)."
            )
        else:
            result.hashboard_note = (
                "Hashboard count recorded; it does not change DCENT_OS support — "
                "support is keyed on the control board."
            )

    if not survivors:
        result.conflict = _conflict_message(pool, hard_keys_used, answers)
        return result

    ranked: list[tuple[int, int, IdentifyCandidate]] = []
    for cand in survivors:
        score = sum(
            1
            for k in hard_keys_used
            if answers.get(k) and answers.get(k) != "unsure" and _row_matches(cand, k, answers[k])
        )
        spec = 0
        if answers.get("model"):
            exact, spec = _model_specificity(cand, answers["model"])
            if exact:
                score += 1  # an exact model-string hit outranks containment hits
        hb_int = answers.get("hashboards", "unsure")
        if (
            hb_int.isdigit()
            and _HASHBOARD_HINTS.get(cand.generation) == int(hb_int)
        ):
            score += 1  # recognition-hint agreement, small nudge only
        cand.score = score
        ranked.append((score, spec, cand))

    ranked.sort(key=lambda t: (-t[0], -t[1], t[2].board_target))
    result.candidates = [t[2] for t in ranked]

    n = len(survivors)
    if n == 1 and len(hard_keys_used) >= 2 and survivors[0].score >= 2:
        result.confidence = "high"
    elif n <= 6:
        result.confidence = "medium"
    else:
        result.confidence = "low"
    return result


def _conflict_message(
    pool: Sequence[IdentifyCandidate],
    hard_keys_used: Sequence[str],
    answers: dict[str, str],
) -> str:
    """Plain-language why-nothing-matched: which answer killed the last rows."""
    sticker = _normalize_model(answers.get("model", "")).removeprefix("bitmain").removeprefix("antminer")
    s23_product = _S23_OEM_PRODUCT_LABELS.get(sticker)
    if s23_product:
        name, cooling, archives_id = s23_product
        return (
            f"Bitmain documents {name} ({cooling}). Identifying a DCENT_OS board target needs its "
            "exact controller marking or revision and a matching OEM firmware or recovery file. "
            "Bitmain product manual listing "
            f"https://m.bitmain.com/support/productManual?archivesId={archives_id}&type=4"
        )

    lines = [
        "Those answers do not match any board in the DCENT_OS hardware "
        "registry — so nothing can be claimed about it (honest dead end, "
        "not a crash)."
    ]
    for key in reversed(hard_keys_used):  # the last-applied filter first
        relaxed = [k for k in hard_keys_used if k != key]
        would = [
            c
            for c in pool
            if all(_row_matches(c, k, answers.get(k, "")) for k in relaxed)
        ]
        if would:
            names = ", ".join(c.board_target for c in would[:4])
            more = f" (+{len(would) - 4} more)" if len(would) > 4 else ""
            lines.append(
                f"The {key}={answers[key]!r} answer eliminated the last "
                f"candidates — without it, the answers point at: {names}{more}. "
                f"Re-answer that question with 'unsure' (or re-check the sticker/"
                "web UI), or the unit may be a model the registry has not "
                "captured yet."
            )
            break
    lines.append(
        "If the miner is reachable, `dcent fingerprint <ip>` reads its exact "
        "control board without guessing."
    )
    return " ".join(lines)


def suggest_next_step(cand: IdentifyCandidate, has_target: bool = False) -> str:
    """The honest 'what to check next' line per candidate tier."""
    if cand.evidence_route_kind:
        return f"Run `dcent board-advisor --board-target {cand.board_target}` for authenticated stock boot inputs."
    confirm = (
        "`dcent fingerprint <ip>` confirms the exact board target"
        if not has_target
        else "`dcent fingerprint` already named it — trust that"
    )
    if cand.tier == "INSTALLABLE":
        return (
            f"Run `dcent preflight --model {cand.board_target}` next — this is "
            "the one tier with a first-install product route today."
        )
    if cand.tier == "ENGINE-BETA":
        return (
            f"Run `dcent preflight --model {cand.board_target}` for the honest "
            "engine-beta verdict (beta engine + management; first install is "
            "not a product route yet). "
            + confirm
        )
    return (
        f"Run `dcent preflight --model {cand.board_target}` to see the "
        "management-only posture (no DCENT_OS engine for this board today). "
        + confirm
    )


# ── interactive walk ─────────────────────────────────────────────────────────


def _ask_formatter(key: str, candidates: Sequence[IdentifyCandidate]) -> tuple[str, list[str]]:
    """Build (prompt text, offered choices) for one question, given what's
    still alive — the adaptive part of the tree: options that would empty
    the pool are still offered (the user may be answering about a unit the
    registry hasn't captured) but the pool state is shown honestly."""
    alive = list(candidates)
    if key == "cooling":
        return (
            "Is the miner air-cooled (fans), water-cooled (hydro — pipes/"
            "fittings, 'Hyd' on the sticker), or in an immersion tank?",
            list(COOLING_CHOICES),
        )
    if key == "series":
        return (
            "Which generation is on the sticker or the web UI's System page? "
            "(the first letter-number group, e.g. S19j Pro → S19 generation)",
            list(SERIES_CHOICES),
        )
    if key == "control_board":
        platforms = sorted({c.control_board for c in alive if c.control_board})
        return (
            "Which control board (the small computer inside the miner)? Stock "
            "Bitmain units are usually Xilinx (older) or Amlogic (newer); "
            "BeagleBone/CV1835/BCB100 boards are typically replacements. "
            "'unsure' is a fine answer.",
            [p for p in CONTROL_BOARD_CHOICES if p == "unsure" or p in platforms],
        )
    if key == "hashboards":
        return (
            "How many hashboards does the unit have? (count the board "
            "compartments; a full-size unit has 3 — this only helps "
            "recognition, it never changes support)",
            list(HASHBOARD_CHOICES),
        )
    return ("", [])


def run_interactive(
    ask: Callable[[str, list[str]], str],
    candidates: Optional[Sequence[IdentifyCandidate]] = None,
) -> IdentifyResult:
    """Walk the question tree via an injected ``ask(prompt, choices)``.

    The CLI injects a rich-backed implementation; tests inject scripts.
    The model-string question is free-form (empty = skip).
    """
    if candidates is None:
        candidates = _identification_candidates()
    answers: dict[str, str] = {}

    alive = list(candidates)
    for key in ("cooling", "series"):
        prompt, choices = _ask_formatter(key, alive)
        value = ask(prompt, choices)
        answers[key] = value
        alive = [c for c in alive if _row_matches(c, key, value)]
        if not alive and answers.get("series") != "s23-generation":
            # nothing left to discriminate — report the conflict honestly
            return identify_from_answers(answers, candidates)

    # free-form model string (sticker / web UI / serial label)
    model = ask(
        "Type the exact model from the sticker or web UI (e.g. 'S19j Pro') "
        "— or press Enter to skip:",
        [],
    )
    if model:
        answers["model"] = model
    if not alive:
        return identify_from_answers(answers, candidates)

    # control board only if it would discriminate among the survivors
    platforms = {c.control_board for c in alive if c.control_board}
    if len(platforms) > 1:
        prompt, choices = _ask_formatter("control_board", alive)
        answers["control_board"] = ask(prompt, choices)

    prompt, choices = _ask_formatter("hashboards", alive)
    answers["hashboards"] = ask(prompt, choices)

    return identify_from_answers(answers, candidates)
