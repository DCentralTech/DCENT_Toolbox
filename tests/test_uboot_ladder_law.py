# SPDX-License-Identifier: GPL-3.0-only
"""RESCUE-PHASE-1 golden ladder law oracle (2026-11-05).

OTA2-RESCUE-DESIGN §3.5 names this proof: the stock ``auto_recovery``
auto-revert ladder is the one unattended bad-boot fallback on the
ladder-rideable families (am1/am2 Zynq) — no stock U-Boot in the held
corpus has bootcount/altbootcmd (design §2.1, the headline negative), so
the ladder is env text and nothing else. This suite is the desk oracle:

* the pinned constants ARE the held stock receipts, byte-for-byte (am1
  default env in the mtd1 U-Boot blob, am1 saved env mtd4 copy1, am2 saved
  env on the held lab unit S19j Pro — sha-pinned receipts from
  S9-UBOOT-LADDER-RE §1);
* the exact script text is property-tested over {stage 0,1,absent} x
  {firmware 1,2} against the law table (bump-then-saveenv BEFORE bootm /
  flip+delete+reset / exit-0 committed) — a strict-text evaluator, not a
  boot dependency (the ladder keeps executing in U-Boot hush, untouched);
* every env the toolbox AUTHORS carries the ladder call and the panic=5
  law in authored bootargs (a panicking kernel re-enters U-Boot, where the
  armed ladder reverts the trial slot);
* the rescue-env migration converts each known pre-law (ladderless) shape
  to its ladder-bearing counterpart with ONLY the required deltas —
  including the lab unit-shaped am2 vendor nandboot, which migrates back to
  the receipt byte-for-byte — and REFUSES unknown boot-script shapes.

research/ is read-only evidence (cite, never edit): tests that read
the receipts skip when the evidence tree is absent (thin checkouts).
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from dcent_toolbox.core.uboot_env import (
    AM2_VENDOR_NANDBOOT_RECEIPT,
    AUTO_RECOVERY_SCRIPT,
    BRAIINS_MTDPARTS,
    FIRMWARE_SELECT_SCRIPT,
    LADDER_CALL,
    LEGACY_AM2_VENDOR_NANDBOOT,
    LEGACY_MINIMAL_BOOTARGS,
    LEGACY_MINIMAL_NAND_BOOT,
    LEGACY_TRANSITION_NANDBOOT,
    MINIMAL_NAND_BOOT,
    S9_VENDOR_NANDBOOT_RECEIPT,
    S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
    S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    TRANSITION_NANDBOOT,
    build_install_env,
    build_stock_transition_env,
    ladder_bootargs_guard,
    migrate_env_ladder,
    parse_uboot_env,
    require_ladder_capable_mtdparts,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
S9_MTD1_UBOOT = REPO_ROOT / "research/extractions/s9/mtd1_uboot.bin"
S9_MTD4_ENV = REPO_ROOT / "research/extractions/s9/mtd4_uboot_env.bin"
AM2_139_ENV_TXT = REPO_ROOT / "research/extractions/s19j-am2-139/uboot_env.txt"

# Receipt sha256 pins (S9-UBOOT-LADDER-RE §1, artifact table; the lab unit env
# text file carries no prior sha pin — it is compared by content only).
S9_MTD1_UBOOT_SHA256 = (
    "69d9a257214963faf51f4d3ed7bb25f1fc98d4073d6ab4e8ff2116e338ded681"
)
S9_MTD4_ENV_SHA256 = (
    "572f92a674b59a04c3819a37116ea9b1edc81fa98361e078014e68f51a50b720"
)


def _receipt(path: Path, sha256: str | None = None) -> bytes | None:
    if not path.is_file():
        return None
    raw = path.read_bytes()
    if sha256 is not None:
        assert hashlib.sha256(raw).hexdigest() == sha256, (
            f"{path.name} receipt bytes drifted (sha256 mismatch) — the "
            "knowledge-base is read-only; re-adjudicate before touching pins"
        )
    return raw


def _env_script_from_blob(blob: bytes, key: str) -> str | None:
    """Extract one ``key=value\\0`` entry from a raw U-Boot env blob."""
    marker = f"{key}=".encode()
    start = blob.find(marker)
    if start < 0:
        return None
    end = blob.find(b"\x00", start)
    return blob[start + len(marker) : end].decode()


# ── (1) The pinned constants ARE the held stock receipts ────────────────────


def test_ladder_constants_match_am2_139_saved_env_receipt() -> None:
    raw = _receipt(AM2_139_ENV_TXT)
    if raw is None:
        pytest.skip("held lab unit S19j Pro saved env absent (thin checkout)")
    env: dict[str, str] = {}
    for line in raw.decode().splitlines():
        key, sep, value = line.partition("=")
        if sep:
            env[key] = value
    assert env["auto_recovery"] == AUTO_RECOVERY_SCRIPT
    assert env["firmware_select"] == FIRMWARE_SELECT_SCRIPT
    assert env["nandboot"] == AM2_VENDOR_NANDBOOT_RECEIPT


def test_ladder_constants_match_am1_default_env_receipt() -> None:
    raw = _receipt(S9_MTD1_UBOOT, S9_MTD1_UBOOT_SHA256)
    if raw is None:
        pytest.skip("held S9 mtd1 U-Boot blob absent (thin checkout)")
    assert _env_script_from_blob(raw, "auto_recovery") == AUTO_RECOVERY_SCRIPT
    assert _env_script_from_blob(raw, "firmware_select") == FIRMWARE_SELECT_SCRIPT
    # The default-env boot path runs the ladder (S9-UBOOT-LADDER-RE §3.1).
    nandboot_default = _env_script_from_blob(raw, "nandboot_default")
    assert nandboot_default == S9_VENDOR_NANDBOOT_RECEIPT


def test_ladder_constants_match_am1_saved_env_receipt() -> None:
    raw = _receipt(S9_MTD4_ENV, S9_MTD4_ENV_SHA256)
    if raw is None:
        pytest.skip("held S9 mtd4 saved env absent (thin checkout)")
    # Redundant env copy1: flag byte at 4, data from 5 (S9-UBOOT-LADDER-RE §1C).
    copy1 = raw[5:0x20000]
    assert _env_script_from_blob(copy1, "auto_recovery") == AUTO_RECOVERY_SCRIPT
    assert _env_script_from_blob(copy1, "firmware_select") == FIRMWARE_SELECT_SCRIPT
    nandboot = _env_script_from_blob(copy1, "nandboot")
    assert nandboot == S9_VENDOR_NANDBOOT_RECEIPT


# ── (2) The ladder semantics law table, evaluated on the exact text ─────────


def _split_pieces(text: str) -> list[str]:
    """Split a hush script on top-level ``;`` / ``&&`` separators.

    Keyword-bearing pieces arrive glued exactly as the receipts write them
    (``then echo ...``, ``elif test ...``, ``else exit 0``) — the parser
    below strips the glue structurally.
    """
    pieces: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == ";":
            pieces.append("".join(current).strip())
            current = []
            i += 1
            continue
        if ch == "&" and text[i : i + 2] == "&&":
            pieces.append("".join(current).strip())
            current = []
            i += 2
            continue
        current.append(ch)
        i += 1
    pieces.append("".join(current).strip())
    return [p for p in pieces if p]


class _LadderOracle:
    """Evaluate the receipt-shaped hush subset the ladder scripts use.

    Strict by construction: accepts exactly the constructs the stock
    receipts use (``if test LHS = RHS; then ...; elif ...; else ...; fi``
    — nested one deep for the slot flip — plus ``&&``/``;`` sequences,
    ``setenv k [v]``, ``echo ...``, ``saveenv``, ``reset``, ``exit 0``).
    Any drift in the script text away from that shape raises — the oracle
    bites before the device does.
    """

    def __init__(self, env: dict[str, str]) -> None:
        self.env = dict(env)
        self.actions: list[str] = []

    def expand(self, text: str) -> str:
        return re.sub(r"\$\{(\w+)\}", lambda m: self.env.get(m.group(1), ""), text)

    def _stmt(self, piece: str) -> None:
        if piece == "saveenv":
            self.actions.append("saveenv")
            return
        if piece == "reset":
            self.actions.append("reset")
            return
        if piece == "exit 0":
            self.actions.append("exit 0")
            return
        if piece.startswith("echo "):
            return
        m = re.fullmatch(r"setenv (\w+)(?: (.*))?", piece)
        if m:
            key, value = m.group(1), m.group(2)
            if value is None:
                self.env.pop(key, None)  # bare `setenv k` = DELETE (the ladder law)
                self.actions.append(f"delete {key}")
            else:
                value = self.expand(value)
                self.env[key] = value
                self.actions.append(f"setenv {key}={value}")
            return
        raise AssertionError(f"ladder oracle: unparseable hush statement {piece!r}")

    def _collect_chain(self, pieces: list[str], i: int) -> tuple[list, list | None, int]:
        """Structurally collect (cond, body) branches + else-body starting at
        pieces[i] == ``if ...``; return (branches, else_body, index after fi)."""

        def take_body(i: int) -> tuple[list, int]:
            body: list = []
            while i < len(pieces):
                p = pieces[i]
                if p.startswith("elif ") or p == "elif":
                    break
                if p == "else" or p.startswith("else "):
                    break
                if p == "fi":
                    break
                if p.startswith("if "):
                    branches, else_body, i = self._collect_chain(pieces, i)
                    body.append(("chain", branches, else_body))
                    continue
                if p.startswith("then "):
                    p = p[5:]
                elif p == "then":
                    i += 1
                    continue
                body.append(("stmt", p))
                i += 1
            return body, i

        branches: list = []
        else_body: list | None = None
        condition = pieces[i][3:].strip()
        i += 1
        while True:
            body, i = take_body(i)
            branches.append((condition, body))
            if i >= len(pieces):
                raise AssertionError("ladder oracle: unterminated if-chain")
            p = pieces[i]
            if p.startswith("elif "):
                condition = p[5:].strip()
                i += 1
                continue
            if p == "else":
                i += 1
                else_body, i = take_body(i)
            elif p.startswith("else "):
                remainder = p[5:]
                i += 1
                else_body, i = take_body(i)
                else_body.insert(0, ("stmt", remainder))
            if i >= len(pieces) or pieces[i] != "fi":
                raise AssertionError("ladder oracle: if-chain not closed by fi")
            i += 1
            return branches, else_body, i

    def _exec_body(self, body: list) -> None:
        for item in body:
            if item[0] == "stmt":
                self._stmt(item[1])
            else:
                self._exec_chain(item[1], item[2])

    def _exec_chain(self, branches: list, else_body: list | None) -> None:
        for condition, body in branches:
            m = re.fullmatch(r"test (\S+) = (\S+)", condition)
            if not m:
                raise AssertionError(f"ladder oracle: unparseable test {condition!r}")
            if self.expand(m.group(1)) == self.expand(m.group(2)):
                self._exec_body(body)
                return
        if else_body is None:
            raise AssertionError("ladder oracle: if-chain fell through with no else")
        self._exec_body(else_body)


def _hush_eval(script: str, env: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Evaluate one ladder script; returns (resulting env, action log).

    The action log pins ORDER-sensitive laws (bump-then-saveenv, reset-last).
    """
    oracle = _LadderOracle(env)
    pieces = _split_pieces(script)
    if not pieces or not pieces[0].startswith("if "):
        raise AssertionError("ladder oracle: script must be a single if-chain")
    branches, else_body, _end = oracle._collect_chain(pieces, 0)
    oracle._exec_chain(branches, else_body)
    return oracle.env, oracle.actions


@pytest.mark.parametrize("firmware", ["1", "2"])
def test_ladder_semantics_stage0_bumps_and_saves_before_boot(firmware: str) -> None:
    """stage=0 is the ARMED trial: bump to 1 + saveenv, never flip, never delete."""
    out, actions = _hush_eval(
        AUTO_RECOVERY_SCRIPT, {"upgrade_stage": "0", "firmware": firmware}
    )
    assert out["upgrade_stage"] == "1"
    assert out["firmware"] == firmware  # the trial slot is NOT flipped
    assert actions == [
        "setenv upgrade_stage=1",
        "saveenv",
    ], "the armed trial bumps the stage and saves — and does nothing else"


@pytest.mark.parametrize("firmware,expected", [("1", "2"), ("2", "1")])
def test_ladder_semantics_stage1_reverts(firmware: str, expected: str) -> None:
    """stage=1 at any later U-Boot pass: flip slot, DELETE both markers,
    saveenv, reset — the one-reset auto-revert."""
    out, actions = _hush_eval(
        AUTO_RECOVERY_SCRIPT,
        {"upgrade_stage": "1", "firmware": firmware, "first_boot": "yes"},
    )
    assert out["firmware"] == expected
    assert "upgrade_stage" not in out  # deletion, never a stage=0 re-arm
    assert "first_boot" not in out
    assert actions[-1] == "reset", "the revert branch ends in reset"
    assert "saveenv" in actions and "delete upgrade_stage" in actions
    assert "delete first_boot" in actions


@pytest.mark.parametrize("stage", [None, "", "2", "committed"])
@pytest.mark.parametrize("firmware", ["1", "2"])
def test_ladder_semantics_absent_stage_is_committed(stage: str, firmware: str) -> None:
    env = {"firmware": firmware}
    if stage is not None:
        env["upgrade_stage"] = stage
    out, actions = _hush_eval(AUTO_RECOVERY_SCRIPT, env)
    assert out == env  # exit 0: the ladder is inert on a committed unit
    assert actions == ["exit 0"]


def test_firmware_select_law() -> None:
    """firmware_select derives the A/B tuple from the slot pointer alone."""
    for firmware, bitstream, name, mtd in (
        ("1", "fpga1", "firmware1", "7"),
        ("2", "fpga2", "firmware2", "8"),
    ):
        out, _actions = _hush_eval(FIRMWARE_SELECT_SCRIPT, {"firmware": firmware})
        assert (out["bitstream"], out["firmware_name"], out["firmware_mtd"]) == (
            bitstream,
            name,
            mtd,
        )


def test_ladder_bump_precedes_bootm_in_every_authored_boot_script() -> None:
    """The 0->1 store happens INSIDE the boot script, hence BEFORE its bootm.

    That ordering is the whole unattended guarantee (S9-UBOOT-LADDER-RE §4c:
    even a kernel that never starts leaves stage=1 stored, so the very next
    reset reverts).
    """
    for script in (
        MINIMAL_NAND_BOOT,
        TRANSITION_NANDBOOT,
        AM2_VENDOR_NANDBOOT_RECEIPT,
    ):
        ladder_pos = script.find("run auto_recovery")
        bootm_pos = script.rfind("bootm")
        assert 0 <= ladder_pos < bootm_pos, script[:60]


# ── (3) Every env WE author carries the ladder + the panic law ──────────────


def test_build_install_env_authors_ladder_and_panic_law() -> None:
    env_bin = build_install_env(
        1, recovery_fit_size=S9_FIRST_INSTALL_RECOVERY_FIT_SIZE,
        recovery_fit_sha256=S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
    )
    env, header = parse_uboot_env(env_bin)
    assert header == 5
    assert env["auto_recovery"] == AUTO_RECOVERY_SCRIPT
    assert env["firmware_select"] == FIRMWARE_SELECT_SCRIPT
    assert LADDER_CALL in env["nand_boot"]
    assert env["bootargs"].endswith("panic=5")
    assert env["upgrade_stage"] == "0"  # armed trial (the flip tuple's stage)
    assert env["first_boot"] == "yes"  # required by the S99 healthy-commit gate


def test_build_stock_transition_env_authors_ladder_and_panic_law() -> None:
    env_bin = build_stock_transition_env(mac="00:11:22:33:44:55")
    env, header = parse_uboot_env(env_bin)
    assert header == 5
    assert env["auto_recovery"] == AUTO_RECOVERY_SCRIPT
    assert env["firmware_select"] == FIRMWARE_SELECT_SCRIPT
    assert LADDER_CALL in env["nandboot"]
    assert "run set_bootargs" in env["nandboot"]
    assert env["set_bootargs"].endswith("panic=5")
    # The authored map is ladder-capable (A/B firmware + fpga pairs).
    require_ladder_capable_mtdparts(env["mtdparts"])
    assert env["mtdparts"] == BRAIINS_MTDPARTS


def test_bootargs_guard_law() -> None:
    assert ladder_bootargs_guard("console=ttyPS0") == "console=ttyPS0 panic=5"
    # Never fight an authored policy we did not set.
    assert ladder_bootargs_guard("console=ttyPS0 panic=10") == "console=ttyPS0 panic=10"
    with pytest.raises(ValueError):
        ladder_bootargs_guard("")


def test_require_ladder_capable_mtdparts_refuses_not_omits() -> None:
    require_ladder_capable_mtdparts(BRAIINS_MTDPARTS)  # the am1 authored map
    # A vintage without the A/B geometry cannot ride the ladder — the
    # env-authoring path must refuse rather than ship inert decoration.
    with pytest.raises(ValueError, match="firmware1"):
        require_ladder_capable_mtdparts("mtdparts=pl35x-nand:512k(boot),2m(fpga1)")


# ── (4) The rescue-env migration: byte-honest conversion, refusal on unknown ─


def test_migration_am2_vendor_shape_returns_receipt_byte_for_byte() -> None:
    """The desk oracle the migration table cites: migrate(strip(lab unit nandboot))
    reproduces the lab unit nandboot exactly — the splice inserts the ladder call
    at the stock position and nothing else."""
    migrated = migrate_env_ladder({"bootcmd": "run nandboot", "nandboot": LEGACY_AM2_VENDOR_NANDBOOT})
    assert migrated["nandboot"] == AM2_VENDOR_NANDBOOT_RECEIPT
    assert migrated["auto_recovery"] == AUTO_RECOVERY_SCRIPT
    assert migrated["firmware_select"] == FIRMWARE_SELECT_SCRIPT


@pytest.mark.parametrize(
    ("boot_key", "legacy", "bearing"),
    [
        ("nand_boot", LEGACY_MINIMAL_NAND_BOOT, MINIMAL_NAND_BOOT),
        ("nandboot", LEGACY_TRANSITION_NANDBOOT, TRANSITION_NANDBOOT),
        ("nandboot", LEGACY_AM2_VENDOR_NANDBOOT, AM2_VENDOR_NANDBOOT_RECEIPT),
    ],
)
def test_migration_splices_only_the_required_deltas(
    boot_key: str, legacy: str, bearing: str
) -> None:
    """Byte-honesty: apart from the two script keys and the boot script
    itself (plus the known pre-law bootargs forms), migration changes
    NOTHING — foreign keys are preserved verbatim, never rewritten."""
    env = {
        "bootcmd": f"run {boot_key}",
        boot_key: legacy,
        "ethaddr": "62:16:64:d1:8f:0e",
        "miner_hwid": "itMloVQU0YakZTO2",
        "mtdparts": BRAIINS_MTDPARTS,
    }
    migrated = migrate_env_ladder(env)
    assert migrated[boot_key] == bearing
    assert migrated["auto_recovery"] == AUTO_RECOVERY_SCRIPT
    assert migrated["firmware_select"] == FIRMWARE_SELECT_SCRIPT
    assert migrated["ethaddr"] == env["ethaddr"]
    assert migrated["miner_hwid"] == env["miner_hwid"]
    assert migrated["mtdparts"] == env["mtdparts"]


def test_migration_upgrades_prelaw_bootargs_to_panic_law() -> None:
    # The minimal install env's authored bootargs gain panic=5.
    migrated = migrate_env_ladder(
        {"bootcmd": "run nand_boot", "nand_boot": LEGACY_MINIMAL_NAND_BOOT, "bootargs": LEGACY_MINIMAL_BOOTARGS}
    )
    assert migrated["bootargs"] == f"{LEGACY_MINIMAL_BOOTARGS} panic=5"


def test_migration_139_receipt_env_is_already_lawful() -> None:
    raw = _receipt(AM2_139_ENV_TXT)
    if raw is None:
        pytest.skip("held lab unit S19j Pro saved env absent (thin checkout)")
    env = dict(
        line.partition("=")[::2]
        for line in raw.decode().splitlines()
        if "=" in line
    )
    migrated = migrate_env_ladder(env)
    # A ladder-bearing stock env is preserved: zero deltas (the scripts pin
    # to the same receipt bytes).
    assert migrated == env


def test_migration_build_install_env_converts_a_prelaw_existing_env() -> None:
    """The toolbox cure for our own two-reboot converts: rebuilding over a
    pre-law minimal env yields the ladder + panic law (CRC law intact)."""
    prelaw = build_uboot_env_prelaw_minimal()
    env_bin = build_install_env(2, existing_env=prelaw)
    env, _header = parse_uboot_env(env_bin)
    assert LADDER_CALL in env["nand_boot"]
    assert env["auto_recovery"] == AUTO_RECOVERY_SCRIPT
    assert env["bootargs"].endswith("panic=5")
    assert env["firmware"] == "2"


def build_uboot_env_prelaw_minimal() -> bytes:
    from dcent_toolbox.core.uboot_env import build_uboot_env

    return build_uboot_env(
        {
            "bootcmd": "run nand_boot",
            "nand_boot": LEGACY_MINIMAL_NAND_BOOT,
            "bootargs": LEGACY_MINIMAL_BOOTARGS,
            "ethact": "Gem.e000b000",
            "firmware": "1",
        }
    )


def test_migration_refuses_unknown_boot_script_shapes() -> None:
    with pytest.raises(ValueError, match="unknown boot-script shape"):
        migrate_env_ladder({"bootcmd": "run nandboot", "nandboot": "nand read 0x2000000 0x2800000; bootm 0x2000000"})
    with pytest.raises(ValueError, match="unknown boot-script shape"):
        migrate_env_ladder({"bootcmd": "run nand_boot", "nand_boot": "bootm 0x3000000"})


def test_migration_refuses_foreign_bootargs_alongside_a_splice() -> None:
    with pytest.raises(ValueError, match="unknown bootargs shape"):
        migrate_env_ladder(
            {
                "bootcmd": "run nand_boot",
                "nand_boot": LEGACY_MINIMAL_NAND_BOOT,
                "bootargs": "console=ttyPS0,115200 root=/dev/mtdblock9",  # foreign
            }
        )


def test_migration_preserves_foreign_bootargs_on_ladderbearing_envs() -> None:
    """panic policy is never forced onto stock-preserved env values
    (OTA2-RESCUE-DESIGN §3.1(a))."""
    stock_bootargs = (
        "console=ttyPS0,115200 noinitrd ubi.mtd=${firmware_mtd} "
        "ubi.block=0,1 root=/dev/ubiblock0_1 r rootfstype=squashfs rootwait"
    )
    migrated = migrate_env_ladder(
        {"bootcmd": "run nandboot", "nandboot": AM2_VENDOR_NANDBOOT_RECEIPT, "bootargs": stock_bootargs}
    )
    assert migrated["bootargs"] == stock_bootargs
    assert "panic=" not in migrated["bootargs"]


def test_migration_env_without_boot_script_is_untouched() -> None:
    env = {"firmware": "2", "bootcmd": "run boot_dcent", "ethaddr": "00:11:22:33:44:55"}
    assert migrate_env_ladder(env) == env
