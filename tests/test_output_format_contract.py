"""Unified output-format contract (CLI-1 / PB-10).

The contract these tests enforce for every TARGET / DATA command in the
CLI-1 ownership set (``asic``, ``live``, ``rules``, ``memory``,
``import``):

1. ``--json`` yields parseable JSON on stdout.
2. ``--csv`` yields EITHER real CSV (a comma-separated header row) OR a
   clear, documented "csv not supported" error to stderr with a nonzero
   exit — NEVER a silently-swallowed Rich table (the PB-10 footgun).
3. The extra per-command formats (yaml / markdown / hex / annotated /
   python) are wired as ``--<fmt>`` store_const into the GLOBAL
   ``output_format`` destination — not a divergent local ``--output`` /
   ``--format`` enum.

All target-contacting subcommands are exercised with a mocked SSH seam
(no live miners) and a mocked credential resolver (no keychain access).
The local commands (``rules``, ``memory``, ``import``) run for real
against ``tmp_path`` only.
"""

from __future__ import annotations

import argparse
import csv
import functools
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import (
    asic as asic_cmd,
    diag as diag_cmd,
    import_profile as import_cmd,
    live as live_cmd,
    rules as rules_cmd,
    verify_mining as verify_mining_cmd,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_args(register, argv: list[str]) -> argparse.Namespace:
    """Run a command module's ``register`` and parse ``argv`` exactly as
    the real CLI would, INCLUDING the global ``--json`` / ``--csv``
    aliasing applied by ``register_all``."""
    from dcent_toolbox.cli.common import add_global_arg_aliases
    from dcent_toolbox.cli.commands import _walk_registered_parsers

    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register(sub)
    # Mirror register_all: apply the global-flag aliases to every nested
    # parser so `--json` / `--csv` reach leaf subcommands.
    for child_parser in sub.choices.values():
        add_global_arg_aliases(child_parser)
        for grandchild in _walk_registered_parsers(child_parser):
            add_global_arg_aliases(grandchild)
    return parser.parse_args(argv)


def _capture(func, args) -> tuple[str, int]:
    """Invoke ``func(args)`` capturing stdout; normalize the return/exit
    code. SystemExit is caught and its code returned."""
    buf = io.StringIO()
    code = 0
    with redirect_stdout(buf):
        try:
            rv = func(args)
            if isinstance(rv, int):
                code = rv
        except SystemExit as exc:  # pragma: no cover - exercised below
            code = int(exc.code or 0)
    return buf.getvalue(), code


def _assert_parseable_json(stdout: str) -> None:
    payload = json.loads(stdout)
    assert payload is not None


def _assert_csv_or_documented_error(stdout: str, code: int, stderr: str) -> None:
    """Either a real CSV header row on stdout (exit 0) OR a documented
    csv-not-supported error (nonzero exit). Never a silent table."""
    if code != 0:
        # Documented error path.
        combined = (stdout + stderr).lower()
        assert "csv" in combined, (
            "csv-unsupported path must mention csv in its error message"
        )
        return
    # Real CSV path — first non-empty line must parse as a CSV header
    # with at least one comma OR a single column. A Rich table would
    # contain box-drawing characters / ANSI, never a clean csv header.
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    assert lines, "csv mode produced no output (silent no-op = PB-10 bug)"
    header = lines[0]
    # Rich tables use box-drawing glyphs; a real CSV header does not.
    assert not any(ch in header for ch in "━─┃│┏┓┗┛╔╗"), (
        f"csv mode silently emitted a Rich table: {header!r}"
    )
    # csv.reader must accept it.
    rows = list(csv.reader(io.StringIO(stdout)))
    assert rows and rows[0], "csv header row missing"


# ---------------------------------------------------------------------------
# Mock SSH seams for the target-contacting subcommands
# ---------------------------------------------------------------------------


_I2CDETECT_FIXTURE = (
    "     0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f\n"
    "40: -- -- -- -- -- -- -- -- 48 -- -- -- 4c -- -- --\n"
    "50: -- -- -- -- -- 55 -- -- -- -- -- -- -- -- -- --\n"
)


def _patch_asic_ssh(monkeypatch):
    """Patch asic engine ``_sync`` calls to use a fake SSH + skip creds."""
    monkeypatch.setattr(asic_cmd, "resolve_password", lambda args: "")

    async def i2c_ssh(ip, user, password, cmd, timeout):
        if "command -v i2cdetect" in cmd:
            return "/usr/sbin/i2cdetect\n"
        if "i2cdetect -y 0" in cmd:
            return _I2CDETECT_FIXTURE
        return "Error: Could not open file"

    async def fpga_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x0000C501\n"

    async def pic_ssh(ip, user, password, cmd, timeout):
        if "dmesg" in cmd:
            return "[12.3] bm1387 i2c write to 0x55\n"
        return "__DCENT_NOT_FOUND__:absent\n"

    from dcent_toolbox.core.asic import fpga_regs, i2c_scan, pic_analyze

    monkeypatch.setattr(
        asic_cmd.i2c_scan, "scan_target_sync",
        functools.partial(i2c_scan.scan_target_sync, ssh=i2c_ssh),
    )
    monkeypatch.setattr(
        asic_cmd.fpga_regs, "read_registers_sync",
        functools.partial(fpga_regs.read_registers_sync, ssh=fpga_ssh),
    )
    monkeypatch.setattr(
        asic_cmd.pic_analyze, "analyze_target_sync",
        functools.partial(pic_analyze.analyze_target_sync, ssh=pic_ssh),
    )


def _patch_live_ssh(monkeypatch):
    """Patch live engine ``_sync`` calls to use a fake SSH + skip creds."""
    monkeypatch.setattr(live_cmd, "resolve_password", lambda args: "")

    async def dev_ssh(ip, user, password, cmd, timeout):
        if "command -v devmem" in cmd:
            return "/usr/sbin/devmem\n"
        return "0x0000C501\n"

    async def probe_ssh(ip, user, password, cmd, timeout):
        return "13 62 00 00\n13 62 02 00\n"

    from dcent_toolbox.core.live import devmem, fpga_regdump, probe_chain

    monkeypatch.setattr(
        live_cmd.devmem, "peek_sync",
        functools.partial(devmem.peek_sync, ssh=dev_ssh),
    )
    monkeypatch.setattr(
        live_cmd.devmem, "poke_sync",
        functools.partial(devmem.poke_sync, ssh=dev_ssh),
    )
    monkeypatch.setattr(
        live_cmd.probe_chain, "probe_chain_sync",
        functools.partial(probe_chain.probe_chain_sync, ssh=probe_ssh),
    )
    monkeypatch.setattr(
        live_cmd.fpga_regdump, "regdump_sync",
        functools.partial(fpga_regdump.regdump_sync, ssh=dev_ssh),
    )


# ---------------------------------------------------------------------------
# asic — init-gen / i2c-scan / fpga-regs / pic-analyze
# ---------------------------------------------------------------------------


def test_asic_init_gen_json_and_csv_contract():
    a_json = _build_args(asic_cmd.register, ["asic", "init-gen", "bm1366", "--json"])
    out, code = _capture(asic_cmd._run_init_gen, a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(asic_cmd.register, ["asic", "init-gen", "bm1366", "--csv"])
    # init-gen genuinely cannot CSV — must be a documented error, not a table.
    out, code = _capture(asic_cmd._run_init_gen, a_csv)
    assert code != 0


@pytest.mark.parametrize(
    "sub,handler",
    [
        ("i2c-scan", "_run_i2c_scan"),
        ("fpga-regs", "_run_fpga_regs"),
        ("pic-analyze", "_run_pic_analyze"),
    ],
)
def test_asic_target_cmds_json_and_csv(monkeypatch, sub, handler, capsys):
    _patch_asic_ssh(monkeypatch)
    extra = ["--model", "S9"] if sub == "pic-analyze" else []

    a_json = _build_args(asic_cmd.register, ["asic", sub, "1.2.3.4", *extra, "--json"])
    out, code = _capture(getattr(asic_cmd, handler), a_json)
    assert code == 0, f"asic {sub} --json exited {code}"
    _assert_parseable_json(out)

    a_csv = _build_args(asic_cmd.register, ["asic", sub, "1.2.3.4", *extra, "--csv"])
    out, code = _capture(getattr(asic_cmd, handler), a_csv)
    err = capsys.readouterr().err
    _assert_csv_or_documented_error(out, code, err)


# ---------------------------------------------------------------------------
# live — devmem peek/poke / probe-chain / fpga regdump
# ---------------------------------------------------------------------------


def test_live_devmem_peek_json_and_csv(monkeypatch):
    _patch_live_ssh(monkeypatch)

    a_json = _build_args(
        live_cmd.register, ["live", "devmem", "peek", "1.2.3.4", "0x40000000", "--json"]
    )
    out, code = _capture(live_cmd._run_devmem_peek, a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(
        live_cmd.register, ["live", "devmem", "peek", "1.2.3.4", "0x40000000", "--csv"]
    )
    out, code = _capture(live_cmd._run_devmem_peek, a_csv)
    _assert_csv_or_documented_error(out, code, "")


def test_live_probe_chain_json_and_csv(monkeypatch):
    _patch_live_ssh(monkeypatch)

    a_json = _build_args(
        live_cmd.register, ["live", "probe-chain", "1.2.3.4", "--chain", "0", "--json"]
    )
    out, code = _capture(live_cmd._run_probe_chain, a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(
        live_cmd.register, ["live", "probe-chain", "1.2.3.4", "--chain", "0", "--csv"]
    )
    out, code = _capture(live_cmd._run_probe_chain, a_csv)
    _assert_csv_or_documented_error(out, code, "")


def test_live_fpga_regdump_json_and_csv(monkeypatch):
    _patch_live_ssh(monkeypatch)

    a_json = _build_args(
        live_cmd.register, ["live", "fpga", "regdump", "1.2.3.4", "--json"]
    )
    out, code = _capture(live_cmd._run_fpga_regdump, a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(
        live_cmd.register, ["live", "fpga", "regdump", "1.2.3.4", "--csv"]
    )
    out, code = _capture(live_cmd._run_fpga_regdump, a_csv)
    _assert_csv_or_documented_error(out, code, "")


def test_live_devmem_poke_refusal_json_and_csv(monkeypatch):
    """The poke refusal path (no safety flag) must honor both formats."""
    _patch_live_ssh(monkeypatch)

    a_json = _build_args(
        live_cmd.register,
        ["live", "devmem", "poke", "1.2.3.4", "0x40000000", "0x1", "--json"],
    )
    out, code = _capture(live_cmd._run_devmem_poke, a_json)
    assert code == 2
    _assert_parseable_json(out)

    a_csv = _build_args(
        live_cmd.register,
        ["live", "devmem", "poke", "1.2.3.4", "0x40000000", "0x1", "--csv"],
    )
    out, code = _capture(live_cmd._run_devmem_poke, a_csv)
    # CSV refusal row, nonzero exit — but still real CSV, not a table.
    assert code == 2
    assert "refusal_reason" in out


# ---------------------------------------------------------------------------
# rules — list / audit-log
# ---------------------------------------------------------------------------


def test_rules_list_json_and_csv(tmp_path, monkeypatch):
    monkeypatch.setenv("DCENT_HOME", str(tmp_path))

    a_json = _build_args(rules_cmd.register, ["rules", "list", "--json"])
    out, code = _capture(lambda args: rules_cmd.run(args), a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(rules_cmd.register, ["rules", "list", "--csv"])
    out, code = _capture(lambda args: rules_cmd.run(args), a_csv)
    _assert_csv_or_documented_error(out, code, "")


def test_rules_audit_log_json_and_csv(tmp_path, monkeypatch):
    monkeypatch.setenv("DCENT_HOME", str(tmp_path))

    a_json = _build_args(rules_cmd.register, ["rules", "audit-log", "--json"])
    out, code = _capture(lambda args: rules_cmd.run(args), a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(rules_cmd.register, ["rules", "audit-log", "--csv"])
    out, code = _capture(lambda args: rules_cmd.run(args), a_csv)
    _assert_csv_or_documented_error(out, code, "")





# ---------------------------------------------------------------------------
# import — apply / preview / dump-source
# ---------------------------------------------------------------------------


REPO_ROOT = Path(__file__).resolve().parents[3]
IMPORT_EXTRACTION = (
    REPO_ROOT / "knowledge-base" / "extractions" / "bitmain-stock-s19jpro-20221226"
)


def _require_import_fixture():
    if not (IMPORT_EXTRACTION / "unpacked").exists():
        pytest.skip(
            "Bitmain S19j Pro reference extraction missing — "
            "import contract test round-trips against it."
        )


def test_import_preview_json_and_csv(tmp_path):
    _require_import_fixture()

    a_json = _build_args(
        import_cmd.register, ["import", "preview", str(IMPORT_EXTRACTION), "--json"]
    )
    out, code = _capture(import_cmd.run, a_json)
    assert code == 0
    _assert_parseable_json(out)

    # dry-run (apply route) CSV — a real flat envelope row.
    a_csv = _build_args(
        import_cmd.register,
        ["import", str(IMPORT_EXTRACTION), "--output", str(tmp_path / "o"),
         "--dry-run", "--csv"],
    )
    out, code = _capture(import_cmd.run, a_csv)
    _assert_csv_or_documented_error(out, code, "")


def test_import_format_and_global_json_interchangeable():
    """``--format json`` and ``--json`` populate the same destination."""
    a1 = _build_args(import_cmd.register, ["import", "x.bmu", "--format", "json"])
    a2 = _build_args(import_cmd.register, ["import", "x.bmu", "--json"])
    assert import_cmd._resolve_format(a1) == "json"
    assert import_cmd._resolve_format(a2) == "json"


# ---------------------------------------------------------------------------
# diag bundle — M-tbx-1: --csv must be real CSV, not a silent table / JSON
# ---------------------------------------------------------------------------


def test_diag_bundle_empty_targets_json_and_csv(monkeypatch):
    # No resolvable targets → the empty-result path. CSV used to fall through
    # to `{"results": []}` JSON (silent contract violation); it must now be CSV.
    monkeypatch.setattr(diag_cmd, "get_targets", lambda args: [])

    a_json = _build_args(diag_cmd.register, ["diag", "bundle", "1.2.3.4", "--json"])
    out, code = _capture(diag_cmd.run_bundle, a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(diag_cmd.register, ["diag", "bundle", "1.2.3.4", "--csv"])
    out, code = _capture(diag_cmd.run_bundle, a_csv)
    _assert_csv_or_documented_error(out, code, "")
    # Even with no rows we still emit a real header (not a JSON masquerade).
    assert out.splitlines()[0].startswith("ip,")


def test_diag_bundle_dry_run_json_and_csv(monkeypatch):
    fake = SimpleNamespace(ip="192.168.1.50")
    monkeypatch.setattr(diag_cmd, "get_targets", lambda args: [fake])

    a_json = _build_args(
        diag_cmd.register, ["diag", "bundle", "192.168.1.50", "--dry-run", "--json"]
    )
    out, code = _capture(diag_cmd.run_bundle, a_json)
    assert code == 0
    _assert_parseable_json(out)

    a_csv = _build_args(
        diag_cmd.register, ["diag", "bundle", "192.168.1.50", "--dry-run", "--csv"]
    )
    out, code = _capture(diag_cmd.run_bundle, a_csv)
    _assert_csv_or_documented_error(out, code, "")
    # The dry-run state row is present in the CSV (proof it's not a silent table).
    assert "dry_run_ready" in out


# ---------------------------------------------------------------------------
# verify-mining — M-tbx-3: --csv must be a documented error, never silent JSON
# ---------------------------------------------------------------------------


def test_verify_mining_csv_is_documented_error_not_json(capsys):
    a_csv = _build_args(
        verify_mining_cmd.register, ["verify-mining", "1.2.3.4", "--csv"]
    )
    out, code = _capture(verify_mining_cmd.run, a_csv)
    err = capsys.readouterr().err
    # Documented csv-unsupported error on a structured proof report.
    _assert_csv_or_documented_error(out, code, err)
    assert code != 0
    # Explicitly NOT a silent JSON masquerade.
    with pytest.raises(json.JSONDecodeError):
        json.loads(out or "")


# ---------------------------------------------------------------------------
# Structural: no command in the set keeps a divergent local --output enum
# ---------------------------------------------------------------------------


def _leaf_option_strings(parser: argparse.ArgumentParser) -> set[str]:
    from dcent_toolbox.cli.commands import _walk_registered_parsers

    opts: set[str] = set()
    for action in parser._actions:
        opts.update(action.option_strings)
    for child in _walk_registered_parsers(parser):
        for action in child._actions:
            opts.update(action.option_strings)
    return opts


@pytest.mark.parametrize(
    "register",
    [asic_cmd.register, live_cmd.register],
)
def test_no_divergent_output_enum(register):
    """asic + live previously used a local ``--output table|json`` enum
    that silently swallowed the global ``--csv`` (PB-10). It must be
    gone; the unified ``--format`` selector replaces it."""
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register(sub)
    cmd_parser = next(iter(sub.choices.values()))
    opts = _leaf_option_strings(cmd_parser)
    assert "--output" not in opts, "divergent --output enum still present"
    assert "--format" in opts, "unified --format selector missing"
