"""The fleet filter expression language (the ePIC 0.18.1 parity lane).

ePIC RigRunner 0.18.1 ships a fleet ``--filter`` expression language over
telemetry/capability fields with the operator set
``eq/ne/in/lt/lte/gt/gte/contains/glob/exists/missing``, repeatable,
AND-composed (``--filter 'telemetry.power-watts.gt=3000'``) — the
EPIC-SEPT2026 acquisition's adopt-list #1 and a scored parity gap (E5).
This module is our grammar: a strict, injection-safe parser (no ``eval``,
bounded expression count/length, one operator per term) plus the matcher
over plain dict telemetry records, shared by the CLI and the fleet-serve
HTTP surface.

Field addressing mirrors the acquisition's dotted form
(``telemetry.power-watts`` → the record's ``{"telemetry": {"power_watts":
...}}`` subtree, with dash/underscore normalization on BOTH the expression
side and the record side so operators write either form). A third
camelCase fallback (added for the Bitaxe fleet-citizen lane, generic for
every backend): a snake/dash spelling also matches its camelCase key
(``board-version`` / ``board_version`` → the raw AxeOS ``boardVersion``
field), so wire-native camelCase records are selectable without
re-declaring every field.

Boolean laws: every term must match (AND); ``exists``/``missing`` need no
value; comparisons are numeric-when-both-sides-parse else
lexicographic; ``in`` takes a comma-list; ``glob`` uses ``fnmatch``
semantics with ``*``/``?``. Unknown fields are MISSING (a term on a
missing field is simply false — never an error — matching the
acquisition's telemetry-optional posture).

=====================================================================
THE BITAXE RECORD VOCABULARY (the fleet-citizen lane's §5.2)
=====================================================================

The matcher above is generic by design; this section standardizes the
record FIELDS the batch layer emits for Bitaxe devices (stock AxeOS and
our own dcentaxe units alike — both speak the AxeOS
``/api/system/info`` shape) so fleet filters can target the family:

* ``make == "bitaxe"`` (``MinerMake.BITAXE``, core/miner.py:18);
* ``model`` — the board family derived by the upstream AxeOS law
  (first digit of ``boardVersion``: ``1→Max, 2→Ultra, 3→UltraHex,
  4→Supra, 6→Gamma, 8→GammaTurbo`` — swarm.component.ts:342-352, held
  clone @ 8b17785), lowercased in records, with two documented
  extensions where the upstream law mis-files real shipping boards:
  ``650→GammaDuo`` and ``7xx→SupraHex`` (the config-650/701/702 factory
  CSVs name them ``gammaduo`` / ``suprahex``; upstream's first-digit
  law would fold the Duo into Gamma and drop Supra Hex to "Other");
* ``asic_model`` — the closed ASIC vocabulary
  :data:`BITAXE_ASIC_MODELS` (the four upstream families + the
  dcentaxe-ahead BM1373 + the two announced-prototype chips — this is
  the roster depth pyasic lacks);
* ``asic_count`` / ``board_version`` / ``device_model`` (raw wire
  spellings preserved under ``bitaxe.*`` for exact-key addressing).

:func:`bitaxe_fleet_record` builds the standardized record from the
device's own GET documents (``/api/system/info`` + optional
``/api/system/asic``); filters then select with either spelling:
``make.eq=bitaxe``, ``model.eq=gamma``, ``asic-model.in=BM1370,BM1366``,
``bitaxe.boardVersion.eq=601``.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from typing import Any, Mapping

__all__ = [
    "FleetFilterError",
    "OPERATORS",
    "FilterTerm",
    "parse_filter_expression",
    "compile_filter",
    "match_record",
    "filter_records",
    "BITAXE_MAKE",
    "BITAXE_MODELS",
    "BITAXE_ASIC_MODELS",
    "BITAXE_BOARD_VERSIONS",
    "BitaxeBoardVariant",
    "derive_bitaxe_model",
    "bitaxe_fleet_record",
]

OPERATORS = ("eq", "ne", "in", "lt", "lte", "gt", "gte", "contains", "glob", "exists", "missing")
_MAX_TERMS = 32
_MAX_TERM_LENGTH = 256
_TERM_RE = re.compile(
    r"\A(?P<field>[A-Za-z0-9_.-]+)\.(?P<op>" + "|".join(OPERATORS) + r")(?P<has_value>=.*)?\Z"
)


class FleetFilterError(ValueError):
    """Refusal from the filter grammar (fail-closed; never a Python eval."""


@dataclass(frozen=True)
class FilterTerm:
    field: str
    op: str
    value: str | None

    def matches(self, record: Mapping[str, Any]) -> bool:
        actual = _lookup(record, self.field)
        if self.op == "exists":
            return actual is not _MISSING
        if self.op == "missing":
            return actual is _MISSING
        if actual is _MISSING:
            return False
        if self.value is None:
            raise FleetFilterError(f"operator {self.op!r} requires a value")
        if self.op == "eq":
            return _compare(actual, self.value) == 0
        if self.op == "ne":
            return _compare(actual, self.value) != 0
        if self.op in ("lt", "lte", "gt", "gte"):
            order = _compare(actual, self.value)
            return {"lt": order < 0, "lte": order <= 0, "gt": order > 0, "gte": order >= 0}[self.op]
        if self.op == "in":
            options = [piece.strip() for piece in self.value.split(",")]
            return any(_compare(actual, option) == 0 for option in options)
        if self.op == "contains":
            return str(_as_text(actual)).find(self.value) >= 0
        if self.op == "glob":
            return fnmatch.fnmatchcase(_as_text(actual), self.value)
        raise FleetFilterError(f"unknown operator {self.op!r}")  # unreachable


class _Missing:
    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return "<missing>"


_MISSING = _Missing()


def _normalize_key(key: str) -> str:
    return key.replace("-", "_").lower()


def _camel_key(key: str) -> str:
    """snake/dash spelling -> its camelCase form (``board_version`` ->
    ``boardVersion``); the identity when there is nothing to fold."""
    words = _normalize_key(key).split("_")
    if len(words) == 1:
        return words[0]
    return words[0] + "".join(word.capitalize() for word in words[1:])


def _lookup(record: Mapping[str, Any], dotted: str) -> Any:
    node: Any = record
    for part in dotted.split("."):
        if not isinstance(node, Mapping):
            return _MISSING
        found: Any = node.get(part, _MISSING)
        if found is _MISSING:
            found = node.get(_normalize_key(part), _MISSING)
        if found is _MISSING:
            # camelCase fallback (generic): a snake/dash spelling also
            # addresses a wire-native camelCase key (AxeOS boardVersion,
            # ASICModel, asicCount, ...). Exact key and dash-normalized
            # key always win first.
            found = node.get(_camel_key(part), _MISSING)
        if found is _MISSING:
            return _MISSING
        node = found
    return node


def _as_number(text: str) -> float | None:
    try:
        return float(text)
    except ValueError:
        return None


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _compare(actual: Any, expected: str) -> int:
    actual_number = _as_number(_as_text(actual))
    expected_number = _as_number(expected)
    if actual_number is not None and expected_number is not None:
        return (actual_number > expected_number) - (actual_number < expected_number)
    actual_text, expected_text = _as_text(actual), expected
    return (actual_text > expected_text) - (actual_text < expected_text)


def parse_filter_expression(expression: str) -> tuple[FilterTerm, ...]:
    """Parse one ``--filter`` expression into its single term.

    Callers compose multiple ``--filter`` repetitions with AND
    (:func:`compile_filter`); a single expression carries exactly one
    operator (the acquisition's grammar — ``field.op=value``).
    """
    if not isinstance(expression, str) or not expression.strip():
        raise FleetFilterError("filter expression must be non-empty")
    if len(expression) > _MAX_TERM_LENGTH:
        raise FleetFilterError(f"filter expression exceeds {_MAX_TERM_LENGTH} characters")
    match = _TERM_RE.match(expression.strip())
    if match is None:
        raise FleetFilterError(
            f"malformed filter expression {expression!r} — the grammar is "
            f"field.operator[=value] with operators {', '.join(OPERATORS)} "
            "(e.g. telemetry.power-watts.gt=3000)"
        )
    op = match.group("op")
    raw_value = match.group("has_value")
    if op in ("exists", "missing"):
        if raw_value is not None:
            raise FleetFilterError(f"{op} takes no value (got {raw_value!r})")
        return FilterTerm(field=match.group("field"), op=op, value=None)
    if raw_value is None or raw_value == "=":
        raise FleetFilterError(f"operator {op!r} requires a value after '='")
    return FilterTerm(field=match.group("field"), op=op, value=raw_value[1:])


def compile_filter(expressions: list[str]) -> tuple[FilterTerm, ...]:
    """Compile the repeatable ``--filter`` list into the AND-composed term set."""
    if not expressions:
        return ()
    if len(expressions) > _MAX_TERMS:
        raise FleetFilterError(f"at most {_MAX_TERMS} filter terms compose")
    terms: list[FilterTerm] = []
    for expression in expressions:
        terms.append(parse_filter_expression(expression))
    return tuple(terms)


def match_record(terms: tuple[FilterTerm, ...], record: Mapping[str, Any]) -> bool:
    """The AND law: every term must match."""
    return all(term.matches(record) for term in terms)


def filter_records(
    terms: tuple[FilterTerm, ...], records: Mapping[str, Mapping[str, Any]]
) -> list[str]:
    """Filter an ``{id: record}`` mapping; return the matching ids in order."""
    return [key for key, record in records.items() if match_record(terms, record)]


# ---------------------------------------------------------------------------
# The Bitaxe record vocabulary (the fleet-citizen lane's §5.2)
# ---------------------------------------------------------------------------

#: The make value Bitaxe devices carry (``MinerMake.BITAXE``).
BITAXE_MAKE = "bitaxe"

#: The closed model-family vocabulary (records store these lowercased).
#: The eight shipping bitaxeorg product lines of the feasibility
#: report's roster (§1) — canonical names from the upstream swarm law,
#: with the two multi-chip extensions the first-digit law mis-files.
BITAXE_MODELS = (
    "max",          # 1xx — BM1397 (S17 donor chip)
    "ultra",        # 2xx — BM1366 (S19 XP)
    "ultrahex",     # 3xx — BM1366 x6 ("hex" in the factory CSVs)
    "supra",        # 4xx — BM1368 (S21)
    "gamma",        # 6xx — BM1370 (S21 Pro)
    "gammaduo",     # 650 — BM1370 x2 (extension: upstream law says Gamma)
    "suprahex",     # 7xx — BM1368 x6 (extension: upstream law says Other)
    "gammaturbo",   # 8xx — BM1370 x2 (GT)
)

#: The closed ASIC vocabulary — deeper than pyasic's roster (the §3
#: baseline note): the four upstream esp-miner families, the
#: dcentaxe-ahead BM1373, and the two announced-prototype chips. This
#: is a READ-side vocabulary (filters select what a device reports);
#: the planner-side option-list registry
#: (fleet_config.BITAXE_ASIC_OPTION_PROFILES) covers only the four
#: upstream families — a BM1373/BM1340/A3197 tuning plan needs the
#: device's own /api/system/asic document, never a registry guess.
BITAXE_ASIC_MODELS = (
    "BM1397", "BM1366", "BM1368", "BM1370",   # upstream esp-miner drivers
    "BM1373",                                  # dcentaxe-hal (S23-class)
    "BM1340", "A3197",                         # announced prototypes (Naja/Ava)
)

#: The 19 shipping board versions (census of the held
#: research/repos/ESP-Miner/config-*.cvs factory NVS configs —
#: every per-board identity row: model family, ASIC, chip count;
#: ``config-custom.cvs`` is the 207-based factory TEMPLATE, not a board).
#: Test-pinned against the held CSVs in place (read-only).


@dataclass(frozen=True)
class BitaxeBoardVariant:
    """One shipping board version's factory identity (config-<ver>.cvs)."""

    board_version: str
    model: str          # canonical BITAXE_MODELS token
    asic: str           # factory asicmodel
    asic_count: int     # chips on board
    frequency: int      # factory asicfrequency (MHz)
    voltage: int        # factory asicvoltage (mV)


BITAXE_BOARD_VERSIONS = {
    "102": BitaxeBoardVariant("102", "max", "BM1397", 1, 425, 1400),
    "201": BitaxeBoardVariant("201", "ultra", "BM1366", 1, 485, 1200),
    "202": BitaxeBoardVariant("202", "ultra", "BM1366", 1, 485, 1200),
    "203": BitaxeBoardVariant("203", "ultra", "BM1366", 1, 485, 1200),
    "204": BitaxeBoardVariant("204", "ultra", "BM1366", 1, 485, 1200),
    "205": BitaxeBoardVariant("205", "ultra", "BM1366", 1, 485, 1200),
    "207": BitaxeBoardVariant("207", "ultra", "BM1366", 1, 485, 1200),
    "302": BitaxeBoardVariant("302", "ultrahex", "BM1366", 6, 485, 1200),
    "303": BitaxeBoardVariant("303", "ultrahex", "BM1366", 6, 485, 1200),
    "400": BitaxeBoardVariant("400", "supra", "BM1368", 1, 490, 1166),
    "401": BitaxeBoardVariant("401", "supra", "BM1368", 1, 490, 1166),
    "402": BitaxeBoardVariant("402", "supra", "BM1368", 1, 490, 1166),
    "403": BitaxeBoardVariant("403", "supra", "BM1368", 1, 490, 1166),
    "601": BitaxeBoardVariant("601", "gamma", "BM1370", 1, 525, 1150),
    "602": BitaxeBoardVariant("602", "gamma", "BM1370", 1, 525, 1150),
    "650": BitaxeBoardVariant("650", "gammaduo", "BM1370", 2, 400, 1150),
    "701": BitaxeBoardVariant("701", "suprahex", "BM1368", 6, 490, 1166),
    "702": BitaxeBoardVariant("702", "suprahex", "BM1368", 6, 490, 1166),
    "801": BitaxeBoardVariant("801", "gammaturbo", "BM1370", 2, 525, 1150),
}


def derive_bitaxe_model(board_version: Any) -> str:
    """boardVersion -> canonical model token (the upstream swarm law).

    The AxeOS law verbatim (swarm.component.ts:342-352, held @ 8b17785):
    first digit ``1→Max, 2→Ultra, 3→UltraHex, 4→Supra, 6→Gamma,
    8→GammaTurbo`` (plus the two upstream literal legacy spellings
    ``2.2→Max`` and ``0.11→Ultra``), returning ``""`` where upstream
    says "Other" — absent beats a fake value in the MISSING posture.
    Two documented DERIVED extensions beyond upstream (each pinned to
    the factory CSV that names the board): ``650→gammaduo`` and
    ``7xx→suprahex``.
    """
    ver = str(board_version or "").strip()
    if not ver:
        return ""
    if ver == "2.2":
        return "max"
    if ver == "0.11":
        return "ultra"
    # The Duo literal BEFORE the 6xx first-digit rule (upstream's law
    # would fold the dual-chip 650 into Gamma).
    if ver == "650":
        return "gammaduo"
    first = ver[0]
    law = {
        "1": "max", "2": "ultra", "3": "ultrahex", "4": "supra",
        "6": "gamma", "8": "gammaturbo",
    }
    if first in law:
        return law[first]
    if first == "7":
        return "suprahex"     # extension: config-701/702 "suprahex"
    return ""


def bitaxe_fleet_record(
    info: Mapping[str, Any],
    asic: Mapping[str, Any] | None = None,
    *,
    ip: str = "",
) -> dict[str, Any]:
    """Build the standardized fleet record for one Bitaxe device.

    ``info`` is the ``GET /api/system/info`` document (stock AxeOS and
    dcentaxe expose the same shape: ``ASICModel``, ``boardVersion``,
    ``version``, ``hostname``, ``macAddr``); ``asic`` is the optional
    ``GET /api/system/asic`` document (``ASICModel``, ``deviceModel``,
    ``asicCount`` — the option-lists payload is NOT copied here, it
    belongs to the planner's bounding law, not the filter record).
    Unknown fields are simply omitted (the MISSING posture) — a filter
    on an omitted field is false, never an error.

    Emits the §5.2 standard fields (``make``/``model``/``asic_model``/
    ``asic_count``/``board_version``/``device_model``, snake_case so
    the dash/underscore law selects either spelling) plus the raw wire
    fields under ``bitaxe.*`` (camelCase keys, addressable verbatim or
    via the camelCase fallback).
    """
    record: dict[str, Any] = {
        "make": BITAXE_MAKE,
        "firmware_class": "bitaxe",
    }
    if ip:
        record["ip"] = ip
    board_version = str(info.get("boardVersion", "") or "").strip()
    model = derive_bitaxe_model(board_version)
    if board_version:
        record["board_version"] = board_version
    if model:
        record["model"] = model
    asic_model = ""
    for source in (asic, info):
        if isinstance(source, Mapping):
            asic_model = str(source.get("ASICModel", "") or "").strip()
            if asic_model:
                break
    if asic_model:
        record["asic_model"] = asic_model
    asic_count: int | None = None
    if isinstance(asic, Mapping):
        raw_count = asic.get("asicCount")
        if isinstance(raw_count, (int, float)) and not isinstance(raw_count, bool):
            asic_count = int(raw_count)
    if asic_count is None and board_version in BITAXE_BOARD_VERSIONS:
        asic_count = BITAXE_BOARD_VERSIONS[board_version].asic_count
    if asic_count is not None:
        record["asic_count"] = asic_count
    device_model = ""
    if isinstance(asic, Mapping):
        device_model = str(asic.get("deviceModel", "") or "").strip()
    if not device_model and board_version in BITAXE_BOARD_VERSIONS:
        device_model = BITAXE_BOARD_VERSIONS[board_version].model
    if device_model:
        record["device_model"] = device_model
    raw: dict[str, Any] = {}
    for key in ("ASICModel", "boardVersion", "version", "hostname", "macAddr"):
        if key in info and info[key] not in (None, ""):
            raw[key] = info[key]
    if isinstance(asic, Mapping):
        for key in ("deviceModel", "asicCount", "swarmColor"):
            if key in asic and asic[key] not in (None, ""):
                raw[key] = asic[key]
    if raw:
        record["bitaxe"] = raw
    return record
