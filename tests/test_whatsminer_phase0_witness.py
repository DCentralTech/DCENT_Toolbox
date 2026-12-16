# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for ``dcent_toolbox.core.whatsminer_phase0_witness`` (Phase-0 prep).

Six classes per the WHATSMINER-M60-DESK-LANE §4.4 build spec:

1. every ``ExpectedBootLine.source_sha256`` matches the pinned IMAGEWTY
   component profile in ``whatsminer_asicdip_recovery`` (single source of
   truth for the SHAs);
2. every pinned pattern actually occurs in the held ``.fex`` member when
   the corpus is on host (skip-if-off-host, house pattern); off-host, the
   offset notes stay well-formed and the module/profile SHAs stay equal;
3. ``classify_boot_line`` matches each literal, rejects a near-miss
   (``PMU: AXP999`` matches nothing) and handles the ``%``-templates;
4. the PMU branch is exhaustive — the pinned boot0's ``PMU: AXP…`` set is
   the complete extractable set (corpus-gated) and the module's answer
   table is exactly the three literals (always);
5. ``plan_phase0_witness()`` output is JSON-serializable, lists all six
   gates, and every authority field is False/none;
6. CLI smoke: ``plan``/``gates`` exit 0 offline; ``classify`` on a
   synthetic 10-line capture produces the expected anchor report.

The held IMAGEWTY image lives under research/ which is
gitignored; on a clean worktree/checkout the corpus-gated tests SKIP with
an explicit reason (honest, disclosed — the off-host assertions still
pin the spelling of every anchor against embedded ASCII fixtures).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from dcent_toolbox.core.whatsminer_asicdip_recovery import (
    ASICDIP_WHATSMINER_IMAGEWTY_PROFILE,
)
from dcent_toolbox.core.whatsminer_phase0_witness import (
    BOOT0_EXPECTED_LINES,
    BOOT0_MEMBER,
    BOOT0_SHA256,
    ENV_FACTS,
    ENV_MEMBER,
    ENV_SHA256,
    PMU_ANSWER_SET_BOOT0,
    PHASE0_GATES,
    SESSION_COMMAND_BLOCKS,
    UBOOT_EXPECTED_LINES,
    UBOOT_MEMBER,
    UBOOT_SHA256,
    classify_boot_line,
    plan_phase0_witness,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------------------
# Class 1 — SHA single-source-of-truth against the IMAGEWTY profile
# ---------------------------------------------------------------------------

class TestAnchorShasMatchImagewtyProfile:
    def test_every_anchor_sha_is_a_pinned_component_sha(self) -> None:
        profile_shas = {c.sha256 for c in ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components}
        for anchor in BOOT0_EXPECTED_LINES + UBOOT_EXPECTED_LINES:
            assert anchor.source_sha256 in profile_shas, (
                f"{anchor.pattern}: sha {anchor.source_sha256} is not a pinned "
                "IMAGEWTY component SHA"
            )

    def test_module_member_shas_match_profile_exactly(self) -> None:
        by_subtype = {c.subtype: c.sha256 for c in ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.components}
        assert BOOT0_SHA256 == by_subtype["BOOT0_0000000000"]
        assert UBOOT_SHA256 == by_subtype["UBOOT_0000000000"]
        assert ENV_SHA256 == by_subtype["ENV_FEX000000000"]

    def test_anchor_members_are_the_named_components(self) -> None:
        assert {a.source_member for a in BOOT0_EXPECTED_LINES} == {BOOT0_MEMBER}
        assert {a.source_member for a in UBOOT_EXPECTED_LINES} == {UBOOT_MEMBER}

    def test_every_anchor_cites_a_gate_and_a_decision(self) -> None:
        for anchor in BOOT0_EXPECTED_LINES + UBOOT_EXPECTED_LINES:
            assert anchor.closes_gate
            assert anchor.decision
            assert anchor.tier


# ---------------------------------------------------------------------------
# Class 2 — corpus-gated occurrence in the held .fex members
# ---------------------------------------------------------------------------

def _held_imagewty() -> Path | None:
    """Walk parents for the held IMAGEWTY image (read-only), else None."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / (
            "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
            "Whatsminer-ALL-Models_1.6.0.1_h616-after20231213.img"
        )
        if candidate.is_file():
            return candidate
    return None


class TestPinnedPatternsOccurInHeldMembers:
    @pytest.fixture(scope="class")
    def held_components(self) -> dict[str, bytes] | None:
        source = _held_imagewty()
        if source is None:
            return None
        import hashlib

        data = source.read_bytes()
        if hashlib.sha256(data).hexdigest() != (
            ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.source_sha256
        ):
            pytest.fail("held IMAGEWTY image hash drift — corpus changed under us")
        offsets = {
            BOOT0_MEMBER: (0x42C00, 65536),
            UBOOT_MEMBER: (0x62C00, 622592),
            ENV_MEMBER: (0x3F8000, 135112),
        }
        out: dict[str, bytes] = {}
        for member, (off, size) in offsets.items():
            blob = data[off : off + size]
            expected_sha = {
                BOOT0_MEMBER: BOOT0_SHA256,
                UBOOT_MEMBER: UBOOT_SHA256,
                ENV_MEMBER: ENV_SHA256,
            }[member]
            assert hashlib.sha256(blob).hexdigest() == expected_sha, (
                f"{member}: component bytes do not match the pinned sha"
            )
            out[member] = blob
        return out

    def test_every_pattern_occurs_in_its_held_member(self, held_components) -> None:
        if held_components is None:
            pytest.skip(
                "held IMAGEWTY image (research/extractions/asicdip/"
                "whatsminer-m2x-m6x-1.6.0.1) is not on this host — gitignored "
                "corpus absent in this checkout"
            )
        for anchor in BOOT0_EXPECTED_LINES + UBOOT_EXPECTED_LINES:
            blob = held_components[anchor.source_member]
            assert anchor.pattern.encode("ascii") in blob, (
                f"{anchor.pattern!r} not found in held {anchor.source_member}"
            )

    def test_pinned_offset_notes_point_at_real_occurrences(self, held_components) -> None:
        """The +0x… inside each offset note must be a true first-occurrence
        offset of the pattern inside the component."""
        import re

        if held_components is None:
            pytest.skip("held IMAGEWTY corpus not on this host (see above)")
        for anchor in BOOT0_EXPECTED_LINES + UBOOT_EXPECTED_LINES:
            match = re.search(r"\+0x([0-9a-fA-F]+)", anchor.source_offset_note)
            assert match is not None, f"no +0x… offset in note: {anchor.source_offset_note}"
            claimed = int(match.group(1), 16)
            blob = held_components[anchor.source_member]
            actual = blob.find(anchor.pattern.encode("ascii"))
            assert actual >= 0 and claimed == actual, (
                f"{anchor.pattern!r}: note claims +0x{claimed:x} but first "
                f"occurrence is +0x{actual:x}"
            )

    def test_offset_notes_wellformed_even_off_host(self) -> None:
        """Off-host fallback: every note cites a component base and a
        +0x… offset, and the env facts carry their own offset notes."""
        import re

        for anchor in BOOT0_EXPECTED_LINES + UBOOT_EXPECTED_LINES:
            assert "0x" in anchor.source_offset_note
            assert re.search(r"\+0x[0-9a-fA-F]+", anchor.source_offset_note)
        for name, facts in ENV_FACTS.items():
            assert re.search(r"\+0x[0-9a-fA-F]+", facts["source_offset_note"]), name
            assert facts["source_sha256"] == ENV_SHA256, name

    def test_env_fact_values_occur_in_held_env_member(self, held_components) -> None:
        if held_components is None:
            pytest.skip("held IMAGEWTY corpus not on this host (see above)")
        env = held_components[ENV_MEMBER]
        for name in ("bootcmd", "console", "nand_root"):
            value = ENV_FACTS[name]["value"]
            assert value.encode("ascii") in env, f"{name}={value} not in held env"
        assert b"bootdelay=0" in env
        # The record's "bootdelay=-2" claim is NOT in the held bytes:
        assert b"bootdelay=-2" not in env


# ---------------------------------------------------------------------------
# Class 3 — classify_boot_line: literals, near-misses, templates
# ---------------------------------------------------------------------------

class TestClassifyBootLine:
    @pytest.mark.parametrize("anchor", list(BOOT0_EXPECTED_LINES) + list(UBOOT_EXPECTED_LINES))
    def test_each_anchor_literal_matches_itself(self, anchor) -> None:
        if "%" in anchor.pattern:
            pytest.skip("template anchor — covered by the template tests below")
        hits = classify_boot_line(anchor.pattern)
        assert anchor in hits

    def test_literals_match_with_line_endings(self) -> None:
        hits = classify_boot_line("PMU: AXP858\r\n")
        assert [h.pattern for h in hits] == ["PMU: AXP858"]

    def test_near_miss_matches_nothing(self) -> None:
        assert classify_boot_line("PMU: AXP999") == ()
        assert classify_boot_line("PMU: axp858") == ()
        assert classify_boot_line(" HELLO! BOOT0 is starting!") == ()
        assert classify_boot_line("HELLO! BOOT0 is starting! (again)") == ()
        assert classify_boot_line("PMU: AXP858 extra") == ()
        assert classify_boot_line("") == ()

    def test_chip_id_template(self) -> None:
        hits = classify_boot_line("the chip id is 0x16f0")
        assert [h.pattern for h in hits] == ["the chip id is 0x%x"]
        assert classify_boot_line("the chip id is 16f0") == ()
        assert classify_boot_line("the chip id is 0x") == ()

    def test_commit_template(self) -> None:
        hits = classify_boot_line("BOOT0 commit : 6a94cf1a-dirty")
        assert [h.pattern for h in hits] == ["BOOT0 commit : %s"]
        assert classify_boot_line("BOOT0 commit :") == ()

    def test_flash_read_template(self) -> None:
        hits = classify_boot_line("sunxi flash read :offset 2000, 16384 bytes OK")
        assert [h.pattern for h in hits] == ["sunxi flash read :offset %x, %d bytes %s"]
        assert classify_boot_line("sunxi flash read :offset xyz, 16384 bytes OK") == ()

    def test_autoboot_template_takes_one_or_two_digits(self) -> None:
        template = "Hit any key to stop autoboot: %2d "
        assert [h.pattern for h in classify_boot_line("Hit any key to stop autoboot:  1 ")] == [template]
        assert [h.pattern for h in classify_boot_line("Hit any key to stop autoboot: 10 ")] == [template]
        assert classify_boot_line("Hit any key to stop autoboot: 100 ") == ()
        assert classify_boot_line("Hit any key to stop autoboot:") == ()

    def test_secure_enable_bit_template(self) -> None:
        hits = classify_boot_line("secure enable bit: 0")
        assert [h.pattern for h in hits] == ["secure enable bit: %d"]

    def test_efex_template(self) -> None:
        hits = classify_boot_line("sunxi_efex_next_action=2")
        assert [h.pattern for h in hits] == ["sunxi_efex_next_action=%d"]

    def test_pmu_found_template_needs_found_suffix(self) -> None:
        # The U-Boot template requires the literal " found" suffix…
        assert [h.pattern for h in classify_boot_line("PMU: AXP858 found")] == [
            "PMU: %s found"
        ]
        # …while the bare name matches ONLY the boot0 literal:
        assert [h.pattern for h in classify_boot_line("PMU: AXP858")] == ["PMU: AXP858"]
        # A name the boot0 table lacks still hits the (held, genuine) U-Boot
        # %s template — anchor matching, not device identification:
        assert [h.pattern for h in classify_boot_line("PMU: AXP999 found")] == [
            "PMU: %s found"
        ]


# ---------------------------------------------------------------------------
# Class 4 — PMU branch exhaustiveness
# ---------------------------------------------------------------------------

class TestPmuBranchExhaustive:
    def test_module_answer_set_is_exactly_three_literals(self) -> None:
        assert PMU_ANSWER_SET_BOOT0 == ("PMU: AXP858", "PMU: AXP1530", "PMU: AXP806")
        assert len(set(PMU_ANSWER_SET_BOOT0)) == 3

    def test_boot0_lines_carry_the_four_way_branch(self) -> None:
        pmu_lines = [a for a in BOOT0_EXPECTED_LINES if "PMU" in a.pattern or "axp" in a.pattern]
        patterns = {a.pattern for a in pmu_lines}
        assert {"PMU: AXP858", "PMU: AXP1530", "PMU: AXP806", "unknow PMU"} <= patterns
        assert "ic cant match axp, please check..." in patterns
        for line in pmu_lines:
            assert line.closes_gate == "G4/N3"

    def test_pmu_set_is_complete_in_held_boot0(self, held_components=None) -> None:
        """Corpus-gated: regex-enumerate every PMU/AXP-shaped string in the
        held boot0 and require it to be exactly the pinned answer set."""
        if held_components is None:
            held = _held_imagewty()
            if held is None:
                pytest.skip(
                    "held IMAGEWTY corpus not on this host — the byte-level "
                    "exhaustiveness enumeration cannot run (gitignored corpus)"
                )
            import hashlib

            data = held.read_bytes()
            assert hashlib.sha256(data).hexdigest() == (
                ASICDIP_WHATSMINER_IMAGEWTY_PROFILE.source_sha256
            )
            blob = data[0x42C00 : 0x42C00 + 65536]
            assert hashlib.sha256(blob).hexdigest() == BOOT0_SHA256
        else:
            blob = held_components[BOOT0_MEMBER]
        import re

        pmu_shaped = sorted(
            set(m.group(0).decode() for m in re.finditer(rb"PMU: AXP[0-9]{3,4}[A-Za-z]{0,2}", blob))
        )
        assert pmu_shaped == ["PMU: AXP1530", "PMU: AXP806", "PMU: AXP858"], (
            "the pinned boot0 gained or lost a PMU: AXP… string — the G4 "
            "answer-set enumeration drifted"
        )
        assert b"unknow PMU" in blob

    def test_uboot_set_is_superset_with_extras(self) -> None:
        """Held-byte note: U-Boot carries a BROADER PMU set (adds AXP152 +
        templates); the G4 anchor stays boot0's — pinned in the module
        docstring and the PMU_ANSWER_SET_UBOOT_EXTRA anchor."""
        uboot_extra = [a for a in UBOOT_EXPECTED_LINES if a.pattern.startswith("PMU: ")]
        assert [a.pattern for a in uboot_extra] == ["PMU: %s found"]
        assert "PMU: AXP152" not in PMU_ANSWER_SET_BOOT0


# ---------------------------------------------------------------------------
# Class 5 — the session plan
# ---------------------------------------------------------------------------

class TestPlanPhase0Witness:
    def test_plan_lists_all_six_gates(self) -> None:
        plan = plan_phase0_witness()
        assert [g.gate_id for g in plan.gates] == ["G1", "G4/N3", "G5", "G2", "G8", "G6"]

    def test_every_gate_has_two_or_more_outcome_branches(self) -> None:
        for gate in plan_phase0_witness().gates:
            assert len(gate.outcome_branches) >= 2, gate.gate_id
            for branch, meaning in gate.outcome_branches:
                assert branch and meaning

    def test_plan_json_serializable_round_trip(self) -> None:
        payload = plan_phase0_witness().to_dict()
        text = json.dumps(payload, indent=2)
        assert json.loads(text) == payload

    def test_every_authority_field_is_false_or_none(self) -> None:
        plan = plan_phase0_witness()
        assert plan.device_contact == "none-at-plan-time"
        assert plan.execution_authorized is False
        assert plan.serial_io_in_toolbox is False
        assert plan.operator_gate == "G-A/G-B"
        payload = plan.to_dict()
        assert payload["execution_authorized"] is False
        assert payload["device_contact"] == "none-at-plan-time"

    def test_command_blocks_run_p0_key_first(self) -> None:
        blocks = list(SESSION_COMMAND_BLOCKS)
        assert blocks[0]["priority"] == "P0"
        assert blocks[0]["closes_gate"] == "G5"
        assert blocks[0]["commands"][0].startswith("dmsetup table --showkeys")
        priorities = [b["priority"] for b in blocks]
        assert priorities == sorted(priorities), "P0→P3 order violated"

    def test_g5_expected_line_shape_pinned(self) -> None:
        g5 = next(g for g in PHASE0_GATES if g.gate_id == "G5")
        assert "aes-xts-plain64" in g5.expected_evidence
        assert "64 hex" in g5.expected_evidence
        assert "/dev/nand0p4" in g5.expected_evidence

    def test_g1_notes_the_unheld_template_honestly(self) -> None:
        g1 = next(g for g in PHASE0_GATES if g.gate_id == "G1")
        assert "NOT held" in g1.expected_evidence
        assert "the system is secure" in g1.expected_evidence

    def test_expected_artifacts_includes_the_key(self) -> None:
        plan = plan_phase0_witness()
        assert any("luks_master_key" in a for a in plan.expected_artifacts)
        assert any("uart_boot_" in a for a in plan.expected_artifacts)
        assert len(plan.nevers) == 2
        assert any("eFuse" in n for n in plan.nevers)
        assert any("fw_setenv" in n for n in plan.nevers)


# ---------------------------------------------------------------------------
# Class 6 — CLI smoke (offline, synthetic capture)
# ---------------------------------------------------------------------------

TOOLBOX_SRC = Path(__file__).resolve().parents[1] / "src"

SYNTHETIC_CAPTURE = (
    "some garbage line\n"
    "HELLO! BOOT0 is starting!\n"
    "BOOT0 commit : 6a94cf1a\n"
    "the chip id is 0x16f0\n"
    "PMU: AXP1530\n"
    "dram size =1024\n"
    "Hit any key to stop autoboot:  1 \n"
    "sunxi flash read :offset 0, 512 bytes OK\n"
    "sunxi_usb_init\n"
    "the system is secure\n"
)


class TestCliSmoke:
    def _run_cli(self, *argv: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "dcent_toolbox.cli.app", *argv],
            capture_output=True,
            text=True,
            env={
                "PYTHONPATH": str(TOOLBOX_SRC),
                "PATH": "/usr/bin:/bin",
                "HOME": "/tmp",
                "COLUMNS": "200",  # keep rich from folding pinned strings
            },
        )

    def test_plan_exits_zero_offline(self) -> None:
        result = self._run_cli("whatsminer-phase0", "plan", "--json")
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert [g["gate_id"] for g in payload["gates"]] == ["G1", "G4/N3", "G5", "G2", "G8", "G6"]
        assert payload["execution_authorized"] is False

    def test_plan_table_render_exits_zero_offline(self) -> None:
        result = self._run_cli("whatsminer-phase0", "plan")
        assert result.returncode == 0, result.stderr
        assert "HELLO! BOOT0 is starting!" in result.stdout
        assert "dmsetup table --showkeys" in result.stdout

    def test_gates_exits_zero_offline(self) -> None:
        result = self._run_cli("whatsminer-phase0", "gates", "--json")
        assert result.returncode == 0, result.stderr
        payload = json.loads(result.stdout)
        assert len(payload["gates"]) == 6
        assert all(len(g["outcome_branches"]) >= 2 for g in payload["gates"])

    def test_classify_on_synthetic_capture(self, tmp_path: Path) -> None:
        log = tmp_path / "uart_boot_synth.log"
        log.write_text(SYNTHETIC_CAPTURE)
        result = self._run_cli("whatsminer-phase0", "classify", "--log", str(log), "--json")
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert report["line_count"] == 10
        assert report["matched_line_count"] == 8
        assert report["unmatched_line_count"] == 2
        gates = dict(report["gates_with_evidence"])
        assert gates["G4/N3"] >= 1      # PMU: AXP1530
        assert gates["G8"] >= 1         # autoboot countdown
        assert gates["G1"] >= 1         # the system is secure
        assert "G6" in gates            # sunxi_usb_init
        patterns = {m["pattern"] for m in report["matched"]}
        assert "the chip id is 0x%x" in patterns
        assert "PMU: AXP1530" in patterns

    def test_classify_missing_log_fails_clean(self, tmp_path: Path) -> None:
        result = self._run_cli(
            "whatsminer-phase0", "classify", "--log", str(tmp_path / "absent.log")
        )
        assert result.returncode == 2
        assert "not found" in result.stderr
