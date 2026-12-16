# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed cross-table drift gate for the board catalog.

The catalog (``core.board_catalog``) is meant to be the ONE place board truth
lives. This gate asserts every board_target / board_family the rest of the
codebase references actually resolves in the catalog, so the six tables that
used to drift silently now agree by test. If a new SKU is added to an install
fact / roadmap / verifier floor / ESP target list without a catalog row, one of
these fails and names the gap — turning "edit 6 tables" into "add 1 catalog
row + the gate stays green".
"""

from __future__ import annotations

from dcent_toolbox.core import board_catalog as bc
from dcent_toolbox.core import generated_capability as gc


def _fact_values(attr):
    from dcent_toolbox.core.installer import iter_install_support_facts

    return {getattr(f, attr) for f in iter_install_support_facts() if getattr(f, attr)}


# ── Determinism / provenance ──────────────────────────────────────────────
def test_catalog_is_deterministic():
    first = bc.build_board_catalog()
    second = bc.build_board_catalog()
    assert first == second
    # sorted by board_target
    assert [d.board_target for d in first] == sorted(d.board_target for d in first)


def test_dcent_os_device_family_values_match_generated_schema_mirror():
    assert bc.DCENT_OS_DEVICE_FAMILY_VALUES == tuple(
        member.value for member in gc.DeviceFamily
    )
    assert bc.DCENT_OS_DEVICE_FAMILY_VALUES == (
        "antminer",
        "esp",
        "whatsminer",
        "avalon",
        "innosilicon",
        "unknown",
    )


def test_every_installable_target_has_a_known_family():
    for descriptor in bc.iter_boards():
        if descriptor.installable:
            assert descriptor.board_family, f"{descriptor.board_target} has no family"
            assert bc.is_known_board_family(descriptor.board_family)


def test_noninstallable_evidence_targets_resolve_without_install_facts():
    fact_targets = _fact_values("board_target")
    for target, family in bc._NONINSTALLABLE_EVIDENCE_BOARDS:
        descriptor = bc.lookup_board(target)
        assert descriptor is not None
        assert descriptor.board_family == family
        assert descriptor.installable is False
        assert "noninstallable-evidence" in descriptor.sources
        assert target not in fact_targets


def test_no_duplicate_targets():
    targets = [d.board_target for d in bc.iter_boards()]
    assert len(targets) == len(set(targets))


def test_stock_input_targets_resolve_with_their_existing_install_authority():
    from dcent_toolbox.core.zynq_stock_boot_inputs import SUPPORTED_TARGETS

    fact_targets = _fact_values("board_target")
    for target in SUPPORTED_TARGETS:
        descriptor = bc.lookup_board(target)
        assert descriptor is not None and descriptor.board_family == "am2"
        assert "stock-boot-inputs" in descriptor.sources
        assert descriptor.installable == (target in fact_targets)
    assert not bc.lookup_board("am2-s19-88").installable


# ── Install facts resolve in the catalog ──────────────────────────────────
def test_every_install_fact_board_target_resolves():
    fact_targets = _fact_values("board_target")
    known = bc.known_board_targets()
    missing = sorted(fact_targets - known)
    assert not missing, f"install facts name board_targets missing from catalog: {missing}"


def test_every_install_fact_board_family_resolves():
    fact_families = _fact_values("board_family")
    missing = sorted(f for f in fact_families if not bc.is_known_board_family(f))
    assert not missing, f"install facts name board_families missing from catalog: {missing}"


# ── The other tables that used to drift ───────────────────────────────────
def test_preflight_known_families_resolve():
    from dcent_toolbox.core.preflight import _KNOWN_DCENTOS_BOARD_FAMILIES

    missing = sorted(
        f for f in _KNOWN_DCENTOS_BOARD_FAMILIES if not bc.is_known_board_family(f)
    )
    assert not missing, f"preflight families missing from catalog: {missing}"


def test_supported_dcentaxe_targets_resolve():
    from dcent_toolbox.core.firmware_validator import SUPPORTED_DCENTAXE_BOARD_TARGETS

    known = bc.known_board_targets()
    missing = sorted(set(SUPPORTED_DCENTAXE_BOARD_TARGETS) - known)
    assert not missing, f"DCENT_axe supported targets missing from catalog: {missing}"


def test_verifier_yield_floor_keys_resolve():
    from dcent_toolbox.core.verifier import DEFAULT_PARTIAL_YIELD_FLOORS

    known_targets = bc.known_board_targets()
    unresolved = []
    for key in DEFAULT_PARTIAL_YIELD_FLOORS:
        # A floor key is either a board_family (possibly via alias) or a
        # concrete board_target.
        if bc.is_known_board_family(key) or key in known_targets:
            continue
        unresolved.append(key)
    assert not unresolved, (
        f"verifier yield-floor keys resolve as neither family nor target: "
        f"{sorted(unresolved)} (add a catalog row or a BOARD_FAMILY_ALIASES entry)"
    )


def test_board_fingerprint_boardtypes_crosswalk_to_families():
    from dcent_toolbox.unlocks.board_fingerprint import BoardType

    known_families = bc.known_board_families()
    for board_type in BoardType:
        families = bc.families_for_board_type(board_type.value)
        if board_type.value == "unknown":
            assert families == ()
            continue
        assert families, f"BoardType.{board_type.name} has no family crosswalk"
        for family in families:
            assert family in known_families, (
                f"BoardType.{board_type.name} crosswalks to unknown family {family!r}"
            )


def test_roadmap_targets_all_ingested():
    from dcent_toolbox.core.antminer_roadmap import build_antminer_roadmap

    known = bc.known_board_targets()
    for row in build_antminer_roadmap():
        for target in row.board_targets:
            assert target in known, f"roadmap target {target!r} was not ingested"


# ── ASIC join sanity + S21 route-safety precursor ─────────────────────────
def test_asic_families_look_like_chip_ids():
    import re

    # BM#### plus an optional variant suffix letter (e.g. BM1397E).
    chip_re = re.compile(r"BM\d{3,4}[A-Z]?")
    for descriptor in bc.iter_boards():
        for chip in descriptor.asic_chips:
            assert chip_re.fullmatch(chip), f"{descriptor.board_target}: bad chip {chip!r}"


def test_s21_variants_are_per_target_disambiguated():
    # Per-target ASIC disambiguation has landed: the load-bearing safety split
    # is now structural (see test_asic_route_safety.py for the full gate). Base
    # S21 is BM1368 ONLY; S21 Pro / S21 XP are BM1370 ONLY — the exclusions that
    # prevent a BM1370 unit routing through the BM1368 path (or vice versa).
    assert bc.asic_chips_for_target("amlogic-s21") == frozenset({"BM1368"})
    for target in ("amlogic-s21pro", "amlogic-s21xp"):
        chips = bc.asic_chips_for_target(target)
        assert "BM1370" in chips and "BM1368" not in chips, f"{target} must be BM1370-only"


def test_s19plus_and_s21plus_are_noninstallable_exact_identity_rows():
    expected = {
        "am2-s19plus": ("am2", frozenset({"BM1398"})),
        "amlogic-s21plus": ("amlogic", frozenset({"BM1370"})),
    }
    for target, (family, chips) in expected.items():
        descriptor = bc.lookup_board(target)
        assert descriptor is not None
        assert descriptor.board_family == family
        assert bc.asic_chips_for_target(target) == chips
        assert descriptor.installable is False
        assert "noninstallable-evidence" in descriptor.sources
        assert bc.install_target_state_for_board_target(target) == "disabled_coming_later"
        assert descriptor.to_dict()["install_target_state"] == "disabled_coming_later"

    catalog = {row["board_target"]: row for row in bc.board_catalog_dict()["boards"]}
    assert catalog["am2-s19plus"]["install_target_state"] == "disabled_coming_later"
    assert catalog["amlogic-s21plus"]["install_target_state"] == "disabled_coming_later"


def test_s17_t17_plus_variants_are_per_target_disambiguated():
    # 2026-08-03 mapping correction (W8-G): the "+" variants carry BM1397 and
    # the "e" variants (S17e/T17e) carry BM1396. Until 2026-08-03 this test
    # pinned the reversal, which originated in PR-056
    # (research/s17/2026-05-16-bm1396-vs-bm1397-disambiguation.md
    # -- model attribution now retracted in that document's correction banner).
    assert "BM1397" in bc.asic_chips_for_target("am2-s17")
    assert bc.asic_chips_for_target("am2-t17") == frozenset({"BM1397"})
    assert bc.asic_chips_for_target("am2-s17plus") == frozenset({"BM1397"})
    assert bc.asic_chips_for_target("am2-t17plus") == frozenset({"BM1397"})


def test_bitaxe_gamma_is_bm1370():
    # Cross-source join check: BITAXE target table + catalog agree.
    assert "BM1370" in bc.asic_chips_for_target("bitaxe-gamma")


def test_research_preview_family_rows_resolve():
    expected = {
        "whatsminer-m60s": "whatsminer-h616",
        "avalon-q-k230": "avalon-k230",
        "avalon-nano3": "avalon-home",
        # Nano 3S dev-stage admission (2026-11-03 campaign, T-11): identity
        # pinned to A3197S / K230 from the TNA-OS register-map RE; carries no
        # install or mining claim beyond the existing KBURN rail evidence.
        "avalon-nano3s": "avalon-home",
    }
    for target, family in expected.items():
        descriptor = bc.lookup_board(target)
        assert descriptor is not None, target
        assert descriptor.board_family == family
        assert "research-preview" in descriptor.sources


def test_avalon_nano3s_row_pins_the_tna_re_identity():
    descriptor = bc.lookup_board("avalon-nano3s")
    assert descriptor is not None
    # Exact silicon family from the TNA-OS v0.4.7 RE (12x A3197S, chip-ID
    # register 0x244 = 0x00a3197a) — sharper than the non-S row's "A319x".
    assert descriptor.asic_families == ("A3197S",)
    assert descriptor.control_board_families == ("K230",)
    assert descriptor.representative_models == ("Avalon Nano 3S",)
    assert descriptor.board_family == "avalon-home"
    # Research-preview rows are never installable and cite no install facts.
    assert descriptor.installable is False
    assert "research-preview" in descriptor.sources


_ESP_MODEL_META = {
    "Max": ("bitaxe-max", 1, "Ssd1306", "supported"),
    "Ultra": ("bitaxe-ultra", 1, "Ssd1306", "supported"),
    "HexUltra": ("bitaxe-hex-ultra", 6, "Ssd1306", "experimental"),
    "Supra": ("bitaxe-supra", 1, "Ssd1306", "supported"),
    "HexSupra": ("bitaxe-hex-supra", 6, "Ssd1306", "experimental"),
    "Gamma": ("bitaxe-gamma", 1, "Ssd1306", "supported"),
    "GammaDuo": ("bitaxe-gamma-duo", 2, "Ssd1306", "experimental"),
    "GammaTurbo": ("bitaxe-gt", 2, "Ssd1306", "experimental"),
    "DcentAxeBm1397": ("dcent-axe-bm1397", 1, "Ssd1306", "experimental"),
    "DcentAxeQuadBm1397": ("dcent-axe-quad-bm1397", 4, "Ssd1306", "experimental"),
    "DcentAxeHexBm1397": ("dcent-axe-hex-bm1397", 6, "Ssd1306", "experimental"),
    # Hammer BC0x (EXPERIMENTAL, 2026-07-27): headless (vendor ST7789 is not
    # driven by DCENT_OS), fan/temp/power=None, mining refused fail-closed.
    "HammerBc01": ("hammer-bc01", 1, "None", "experimental"),
    "HammerBc01Pro": ("hammer-bc01-pro", 1, "None", "experimental"),
    "HammerBc02": ("hammer-bc02", 2, "None", "experimental"),
    "HammerBc04": ("hammer-bc04", 4, "None", "experimental"),
    # Hammer DC0x (EXPERIMENTAL, 2026-07-27): the SCRYPT boards
    # (MSBT0501). Headless, temp/power = None so mining is refused
    # fail-closed; DC04/DC06 declare their real EMC2302 fan controller.
    "HammerDc02": ("hammer-dc02", 2, "None", "experimental"),
    "HammerDc04": ("hammer-dc04", 4, "None", "experimental"),
    "HammerDc06": ("hammer-dc06", 6, "None", "experimental"),
    # Lucky Miner LVxx (EXPERIMENTAL): stock BitAxe SSD1306 OLED.
    "LuckyLv06": ("lucky-lv06", 1, "Ssd1306", "experimental"),
    "LuckyLv07": ("lucky-lv07", 2, "Ssd1306", "experimental"),
    "LuckyLv08": ("lucky-lv08", 9, "Ssd1306", "experimental"),
    # Nerd multi-ASIC + Q-series. All carry the Lilygo T-Display S3 the Nerd
    # board class drives; the firmware runs them headless for want of an ST7789
    # driver, which is a driver gap, not a different panel.
    "NerdQX": ("nerdqx", 4, "TDisplayS3", "experimental"),
    "NerdHaxeGamma": ("nerdhaxe-gamma", 6, "TDisplayS3", "experimental"),
    "NerdEko": ("nerdeko", 12, "TDisplayS3", "experimental"),
    "Q1370": ("q1370", 4, "TDisplayS3", "experimental"),
    "Q1373": ("q1373", 4, "TDisplayS3", "experimental"),
    # NerdAxe pair — single-ASIC, same T-Display S3. Corrected 2026-07-28: the
    # parent is BM1366 + DS4432U, the γ is BM1370 + TPS546. One row used to
    # claim the γ's silicon under the parent's name.
    "NerdAxe": ("nerdaxe", 1, "TDisplayS3", "experimental"),
    "NerdAxeGamma": ("nerdaxe-gamma", 1, "TDisplayS3", "experimental"),
    "NerdQaxePlus": ("nerdqaxe-plus", 4, "TDisplayS3", "experimental"),
    "NerdQaxePP": ("nerdqaxe-pp", 4, "TDisplayS3", "experimental"),
    "NerdOctaxePlus": ("nerdoctaxe-plus", 8, "TDisplayS3", "experimental"),
    "NerdOctaxeGamma": ("nerdoctaxe-gamma", 8, "TDisplayS3", "experimental"),
    "NerdNOS": ("nerdnos", 1, "None", "experimental"),
    "BitForgeNano": ("bitforge-nano", 2, "None", "experimental"),
    "BitaxeNaja": ("bitaxe-naja", 2, "None", "experimental"),
}


def _repo_root():
    from pathlib import Path

    return Path(__file__).resolve().parents[3]


def _rust_literal(body: str, field: str) -> str:
    import re

    match = re.search(rf'{field}:\s*"([^"]+)"', body)
    assert match, f"missing Rust string field {field} in {body!r}"
    return match.group(1)


def _rust_enum(body: str, field: str, enum: str) -> str:
    import re

    match = re.search(rf"{field}:\s*{enum}::(\w+)", body)
    assert match, f"missing Rust enum field {field}::{enum} in {body!r}"
    return match.group(1)


def _rust_bool(body: str, field: str) -> bool:
    import re

    match = re.search(rf"{field}:\s*(true|false)", body)
    assert match, f"missing Rust bool field {field} in {body!r}"
    return match.group(1) == "true"


def _rust_live_proof(body: str) -> str:
    raw = _rust_enum(body, "live_proof", "LiveProof")
    return {
        "None": "none",
        "Host": "host",
        "FocusedRun": "focused-run",
        "SustainedSoak": "sustained-soak",
    }[raw]


def _rust_esp_board_version_profiles() -> dict[str, dict]:
    import re

    board_rs = (
        _repo_root()
        / "projects"
        / "dcentos-esp"
        / "dcentaxe-hal"
        / "src"
        / "board.rs"
    )
    src = board_rs.read_text(encoding="utf-8")
    # The array length is READ FROM THE RUST SOURCE, never hardcoded here.
    # Three hardcoded copies of the row count used to live in this file and
    # every new board family had to remember all three; the count now comes
    # from the one place that is authoritative.
    array = re.search(
        r"pub const ALL: \[BoardVersionProfile; (?P<declared>\d+)\] = \[(?P<body>.*?)\n\s*\];",
        src,
        re.S,
    )
    assert array, "failed to locate BoardVersionProfile::ALL in dcentaxe-hal"
    declared_len = int(array.group("declared"))

    rows: dict[str, dict] = {}
    seen_versions: list[str] = []
    for row in re.finditer(r"Self\s*\{(?P<body>.*?)\n\s*\},", array.group("body"), re.S):
        body = row.group("body")
        model_key = _rust_enum(body, "model", "BitAxeModel")
        board_target, chip_count, display_kind, support_status = _ESP_MODEL_META[model_key]
        version = _rust_literal(body, "board_version")
        seen_versions.append(version)
        rows[version] = {
            "board_version": version,
            "board_target": board_target,
            "model_key": model_key,
            "asic": _rust_literal(body, "asic_model"),
            "chip_count": chip_count,
            "power_controller": _rust_enum(body, "power_controller", "PowerControllerKind"),
            "fan_controller": _rust_enum(body, "fan_controller", "FanControllerKind"),
            "temp_sensor": _rust_enum(body, "temp_sensor", "TempSensorKind"),
            "has_ina260": _rust_bool(body, "has_ina260"),
            "display_kind": display_kind,
            "live_proof": _rust_live_proof(body),
            "support_status": "experimental" if _rust_enum(body, "power_controller", "PowerControllerKind") == "Ds4432u" else support_status,
        }

    # A duplicate `board_version` in the Rust array is a SAFETY defect, not a
    # cosmetic one: `BoardVersionProfile::find()` is a linear first-match scan,
    # so the second row is unreachable and the board it describes silently
    # resolves to the first row's model/chip-count. It would ALSO vanish here
    # (dict assignment overwrites), turning a real collision into a confusing
    # length mismatch. Fail loudly, at the collision.
    duplicates = sorted({v for v in seen_versions if seen_versions.count(v) > 1})
    assert not duplicates, (
        f"duplicate board_version key(s) in BoardVersionProfile::ALL: {duplicates}; "
        "a duplicate is unreachable dead code in find() and silently collapses "
        "the drift mirror"
    )
    # Guards the declared array length against the rows actually parsed: a
    # stale `[BoardVersionProfile; N]` literal or a row this regex failed to
    # match would otherwise pass silently.
    assert len(seen_versions) == declared_len, (
        f"BoardVersionProfile::ALL declares {declared_len} rows but "
        f"{len(seen_versions)} parsed"
    )
    return rows


def test_esp_board_version_catalog_mirrors_dcentaxe_hal_registry():
    rust_rows = _rust_esp_board_version_profiles()
    esp_rows = tuple(bc.iter_esp_board_versions())
    mirrored = {row.board_version: row.to_dict() for row in esp_rows}

    # Same collapse hazard on the Python side of the mirror.
    assert len(mirrored) == len(esp_rows), (
        "duplicate board_version in ESP_BOARD_VERSION_PROFILES: "
        f"{len(esp_rows)} rows collapsed to {len(mirrored)} keys"
    )
    # Row COUNT is derived from the Rust source (see
    # _rust_esp_board_version_profiles) — do not reintroduce a magic number.
    assert len(mirrored) == len(rust_rows)
    assert mirrored == rust_rows


def test_esp_board_version_lookup_pins_power_and_display_traps():
    supra_ds4432u = bc.lookup_esp_board_version("400")
    assert supra_ds4432u is not None
    assert supra_ds4432u.board_target == "bitaxe-supra"
    assert supra_ds4432u.power_controller == "Ds4432u"
    assert supra_ds4432u.has_ina260 is True

    supra_tps546 = bc.lookup_esp_board_version("402")
    assert supra_tps546 is not None
    assert supra_tps546.board_target == "bitaxe-supra"
    assert supra_tps546.power_controller == "Tps546"
    assert supra_tps546.has_ina260 is False

    gamma_turbo = bc.lookup_esp_board_version("801")
    assert gamma_turbo is not None
    assert gamma_turbo.board_target == "bitaxe-gt"
    assert gamma_turbo.fan_controller == "Emc2103"
    assert gamma_turbo.live_proof == "focused-run"
    assert gamma_turbo.support_status == "experimental"

    dcent_hex = bc.lookup_esp_board_version("920")
    assert dcent_hex is not None
    assert dcent_hex.board_target == "dcent-axe-hex-bm1397"
    assert dcent_hex.display_kind == "Ssd1306"
    assert dcent_hex.live_proof == "host"

    # M-5 (FULL_PREFAB_REVIEW_2026-07-11): row 900 must carry the firmware
    # power truth — TPS546 VRM, no INA260 (dcent-axe-BM1397 netlist, PREFAB
    # R-10). A Ds4432u/has_ina260=True regression here is the
    # power-inversion-class drift the review flagged.
    dcent_single_legacy = bc.lookup_esp_board_version("900")
    assert dcent_single_legacy is not None
    assert dcent_single_legacy.power_controller == "Tps546"
    assert dcent_single_legacy.has_ina260 is False

    # H-3: the canonical 9### registry rows are wired live and identical to
    # their legacy aliases (BOARD_VERSION_REGISTRY.md §5 migration).
    for canonical, legacy in (("9010", "900"), ("9040", "910"), ("9060", "920")):
        canon = bc.lookup_esp_board_version(canonical)
        alias = bc.lookup_esp_board_version(legacy)
        assert canon is not None, canonical
        assert alias is not None, legacy
        assert canon.to_dict() == {**alias.to_dict(), "board_version": canonical}
    dcent_single = bc.lookup_esp_board_version("9010")
    assert dcent_single.board_target == "dcent-axe-bm1397"
    assert dcent_single.power_controller == "Tps546"
    assert dcent_single.has_ina260 is False

    # Lucky Miner LVxx (4-digit `2XXX` third-party namespace). Two traps are
    # pinned here:
    #  * the vendor's own "302" string is NOT usable — it is the genuine
    #    BitAxe Hex Ultra row, a 6-chip 3-domain board. LV08 is 9 chips on ONE
    #    domain; resolving one as the other is a rail-voltage safety event.
    #  * no Lucky hardware exists on any bench: live_proof stays "none" and
    #    support_status stays "experimental".
    lucky = {v: bc.lookup_esp_board_version(v) for v in ("2006", "2007", "2008")}
    for version, row in lucky.items():
        assert row is not None, version
        assert row.asic == "BM1366"
        assert row.power_controller == "Tps546"
        assert row.fan_controller == "Emc2302"
        assert row.temp_sensor == "Tmp1075"
        assert row.live_proof == "none"
        assert row.support_status == "experimental"
    assert lucky["2006"].board_target == "lucky-lv06"
    assert lucky["2006"].chip_count == 1
    assert lucky["2007"].chip_count == 2
    assert lucky["2008"].board_target == "lucky-lv08"
    assert lucky["2008"].chip_count == 9
    hex_ultra_302 = bc.lookup_esp_board_version("302")
    assert hex_ultra_302 is not None
    assert hex_ultra_302.board_target == "bitaxe-hex-ultra"
    assert hex_ultra_302.chip_count == 6

    # Third-party ESP board_targets resolve to the ESP device family (they are
    # ESP32-S3 BitAxe-class boards); an "unknown" here mis-routes every ESP
    # consumer that keys on the family.
    for target in ("lucky-lv06", "lucky-lv08", "hammer-bc04", "hammer-dc06"):
        assert bc.device_family_for_board_target(target) == "esp", target


# ── Runtime PRODUCERS (classifier / detector / flash_readiness) resolve ────
# The install-fact/roadmap gates above pass by construction (the catalog
# ingests them). These gates cover the producers the catalog does NOT ingest —
# the runtime classifier and network detector that EMIT board_targets/families,
# and the flash_readiness registry — so a drift in any of those cannot slip in
# silently. Extraction is by AST so a NEW literal added to those functions is
# auto-tracked (no hand-maintained mirror to forget).

def _value_strings(node) -> set:
    """String constants in *value position* of an expression.

    Recurses through ``if/else`` (IfExp) branches and ``and/or`` (BoolOp)
    operands, but NOT into an IfExp's test — so a ternary like
    ``"am3-bb-s19jpro" if "s19j" in model else "am3-bb"`` yields the two
    ASSIGNED values, not the ``"s19j"`` condition substring.
    """
    import ast

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.IfExp):
        return _value_strings(node.body) | _value_strings(node.orelse)
    if isinstance(node, ast.BoolOp):
        out: set = set()
        for value in node.values:
            out |= _value_strings(value)
        return out
    return set()


def _string_literals_in_returns(func_node) -> set:
    import ast

    out: set = set()
    for node in ast.walk(func_node):
        if isinstance(node, ast.Return) and node.value is not None:
            out |= _value_strings(node.value)
    return out


def _assigned_string_literals(module, attr_name: str) -> set:
    """String constants assigned (in value position) to ``*.attr_name`` or a
    bare ``attr_name`` in a module's source (AST)."""
    import ast
    from pathlib import Path

    src = Path(module.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    out: set = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        hits_target = any(
            (isinstance(t, ast.Attribute) and t.attr == attr_name)
            or (isinstance(t, ast.Name) and t.id == attr_name)
            for t in node.targets
        )
        if hits_target:
            out |= _value_strings(node.value)
    return out


def _classifier_board_targets() -> set:
    import ast
    from pathlib import Path
    from dcent_toolbox.core import preflight

    src = Path(preflight.__file__).read_text(encoding="utf-8")
    tree = ast.parse(src)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and "board_target" in node.name:
            out |= _string_literals_in_returns(node)
    return out


_TARGET_SENTINELS = {"", "unknown"}


def test_classifier_board_targets_resolve():
    from dcent_toolbox.core import detector

    emitted = _classifier_board_targets()
    emitted |= _assigned_string_literals(detector, "board_target")
    known = bc.known_board_targets()
    missing = sorted(t for t in emitted if t not in _TARGET_SENTINELS and t not in known)
    assert not missing, (
        f"classifier/detector emit board_targets missing from catalog: {missing} "
        f"(add a catalog row — a coarse fallback goes in _CLASSIFIER_FALLBACK_BOARDS)"
    )


def test_detector_board_families_resolve():
    from dcent_toolbox.core import detector

    emitted = _assigned_string_literals(detector, "board_family")
    missing = sorted(
        f for f in emitted if f not in {"unknown", ""} and not bc.is_known_board_family(f)
    )
    assert not missing, (
        f"detector emits board_families missing from catalog: {missing} "
        f"(add a BOARD_FAMILY_ALIASES entry or a catalog family)"
    )


def test_flash_readiness_rows_resolve():
    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )
    from dcent_toolbox.core.flash_readiness import build_flash_readiness

    known_targets = bc.known_board_targets()
    archive_evidence_only = {
        profile.board_target
        for profile in held_xilinx_media_profiles()
        if not profile.registered_policy_target
    }
    bad_targets = []
    bad_families = []
    for row in build_flash_readiness():
        target = getattr(row, "board_target", "")
        family = getattr(row, "board_family", "")
        if (
            target
            and target not in _TARGET_SENTINELS
            and target not in archive_evidence_only
            and target not in known_targets
        ):
            bad_targets.append(target)
        if family and family != "unknown" and not bc.is_known_board_family(family):
            bad_families.append(family)
    assert not bad_targets, f"flash_readiness rows name board_targets missing from catalog: {sorted(set(bad_targets))}"
    assert not bad_families, f"flash_readiness rows name board_families missing from catalog: {sorted(set(bad_families))}"


def test_archive_only_xilinx_evidence_never_becomes_a_hardware_descriptor():
    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )
    from dcent_toolbox.core.zynq_stock_boot_inputs import SUPPORTED_TARGETS

    archive_only = {
        profile.board_target
        for profile in held_xilinx_media_profiles()
        if not profile.registered_policy_target
    }
    assert len(archive_only) == 20
    for target in archive_only - set(SUPPORTED_TARGETS):
        assert bc.lookup_board(target) is None
        assert bc.install_target_state_for_board_target(target) == "disabled_coming_later"
