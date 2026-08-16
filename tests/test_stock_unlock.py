# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline tests for the per-stock-label unlock dispatcher + SSH kit rail.

Pins the fail-closed contract (unknown labels never fall through), the
honest re_pending status for the third-party-proven current-gen labels, the
lock-window routing, and the persistence-kit validator.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

import pytest

from dcent_toolbox.core import stock_unlock_strategy as sus
from dcent_toolbox.core import ssh_kit
from dcent_toolbox.cli.commands import stock_unlock as cli


# --- label parser -----------------------------------------------------------


def test_parse_current_gen_labels():
    label = sus.parse_stock_label("FR-1.76(251015-S5ff)")
    assert label.fr_version == "FR-1.76"
    assert label.build_date is not None
    assert (label.build_date.year, label.build_date.month, label.build_date.day) == (2025, 10, 15)
    # hash tails are stripped from the model tag
    assert label.model_tag == ""


def test_parse_label_with_model_tag():
    label = sus.parse_stock_label("FR-1.39(260318-S21-Pro+)")
    assert label.fr_version == "FR-1.39"
    assert label.model_tag == "S21-Pro+"
    assert label.build_date.isoformat() == "2026-03-18"


def test_parse_plain_iso_date_fallback():
    label = sus.parse_stock_label("compile time: 2023-11-15 14:22:01")
    assert label.fr_version == ""
    assert label.build_date.isoformat() == "2023-11-15"


def test_parse_empty_label_refused():
    with pytest.raises(ValueError):
        sus.parse_stock_label("   ")


# --- dispatcher: windows + fail-closed --------------------------------------


def test_dispatch_third_party_proven_current_gen_labels_are_re_pending():
    for raw in ("FR-1.12(251009-S3a2b)", "FR-1.76(251015-S5ff)", "FR-1.104(251202-S19kPro)"):
        result = sus.dispatch_stock_unlock(raw, "amlogic")
        assert result.status == sus.STATUS_RE_PENDING, raw
        assert result.third_party_proven is True, raw
        assert result.strategy_id == "aml-current-gen-per-label"
        # never a runnable claim
        assert "--yes" not in result.plan_command
        assert "NOT built" in result.summary or "not built" in result.summary.lower()


def test_dispatch_unknown_current_gen_label_fails_closed():
    result = sus.dispatch_stock_unlock("FR-9.99(260701-S7zz)", "amlogic")
    assert result.status == sus.STATUS_NO_STRATEGY
    assert result.strategy_id == "no_strategy"
    assert "NEW per-label RE target" in result.summary or "official-upgrade" in result.summary


def test_dispatch_amlogic_lock_windows():
    assert sus.dispatch_stock_unlock("2023-11-15", "aml").strategy_id == "aml-prelock-direct"
    assert (
        sus.dispatch_stock_unlock("2024-06-01", "amlogic").strategy_id
        == "aml-locked-otg-downgrade"
    )
    # Feb-2024 build carrying FR-1.28 is genuinely pre-lock
    assert sus.dispatch_stock_unlock("FR-1.28(240201)", "amlogic").strategy_id == "aml-prelock-direct"


def test_dispatch_zynq_windows():
    assert (
        sus.dispatch_stock_unlock("2019-06-11 17:20:51", "xil").strategy_id
        == "zynq-prejul2019-cgi-overwrite"
    )
    assert (
        sus.dispatch_stock_unlock("2019-07-31 15:11:14", "zynq").strategy_id
        == "zynq-jul312019-runme-patcher"
    )
    zynq_new = sus.dispatch_stock_unlock("2021-03-02", "zynq")
    # Challenge-session correction (2026-08-14): post-Jul-2019 Zynq
    # dispatches to the per-stock-label network lane (re_pending) with the
    # SD rail surfaced as the physical-fallback alternative.
    assert zynq_new.strategy_id == "zynq-current-gen-per-label"
    assert zynq_new.status == sus.STATUS_RE_PENDING
    assert any(
        alt["strategy_id"] == "zynq-postjul2019-sd-rail"
        for alt in zynq_new.to_dict()["alternatives"]
    )


def test_dispatch_bb_and_cv():
    assert sus.dispatch_stock_unlock("any", "bb").strategy_id == "bb-22322-root-privesc"
    cv = sus.dispatch_stock_unlock("any", "cv")
    # Challenge-session correction (2026-08-14): the blanket CV denial is
    # retired — the userspace rail (daemons listener + upgrade.cgi→daemonc
    # BMU parser) is desk-proven on held CV stock, so the honest verdict is
    # a re_pending engineering target, not "no strategy".
    assert cv.strategy_id == "cvitek-daemons-bmu-rail"
    assert cv.status == sus.STATUS_RE_PENDING


def test_dispatch_undated_labels_fail_closed():
    for family in ("amlogic", "zynq"):
        result = sus.dispatch_stock_unlock("unknown-version", family)
        assert result.status == sus.STATUS_NO_STRATEGY, family


def test_dispatch_unknown_family_refused():
    with pytest.raises(ValueError, match="unknown board family"):
        sus.dispatch_stock_unlock("2024-01-01", "mips")


def test_every_dispatch_is_plan_only():
    for raw, family in (
        ("FR-1.76(251015-S5ff)", "amlogic"),
        ("2023-11-15", "amlogic"),
        ("2024-06-01", "amlogic"),
        ("2019-07-31", "zynq"),
        ("any", "bb"),
        ("any", "cv"),
    ):
        payload = sus.dispatch_stock_unlock(raw, family).to_dict()
        assert payload["authorizes_execution"] is False
        assert payload["device_contact"] == "none"
        assert payload["plan_only"] is True


def test_registry_lists_all_strategies():
    rows = sus.list_strategies()
    ids = {row["strategy_id"] for row in rows}
    assert {
        "zynq-prejul2019-cgi-overwrite",
        "zynq-jul312019-runme-patcher",
        "zynq-postjul2019-sd-rail",
        "bb-22322-root-privesc",
        "aml-prelock-direct",
        "aml-locked-otg-downgrade",
        "aml-official-upgrade-escape",
        "aml-current-gen-per-label",
        "zynq-current-gen-per-label",
        "cvitek-daemons-bmu-rail",
    } <= ids
    for row in rows:
        assert row["authorizes_execution"] is False


# --- official-upgrade escape (operator_gated alternative lane) ---------------


def test_official_upgrade_escape_strategy_is_operator_gated():
    rows = {row["strategy_id"]: row for row in sus.list_strategies()}
    escape = rows["aml-official-upgrade-escape"]
    assert escape["status"] == sus.STATUS_OPERATOR_GATED
    assert escape["families"] == ["amlogic"]
    # the operator performs the push in the vendor UI; the toolbox only
    # re-observes the label afterwards — never a stock push executor
    assert "vendor" in escape["summary"].lower()
    assert "stock-unlock" in escape["plan_command"]
    assert escape["authorizes_execution"] is False


def test_locked_window_dispatch_offers_escape_as_alternative():
    result = sus.dispatch_stock_unlock("2024-06-01", "amlogic")
    assert result.strategy_id == "aml-locked-otg-downgrade"
    assert result.status == sus.STATUS_READY
    alts = {a["strategy_id"]: a for a in result.alternatives}
    assert "aml-official-upgrade-escape" in alts
    assert alts["aml-official-upgrade-escape"]["status"] == sus.STATUS_OPERATOR_GATED
    payload = result.to_dict()
    assert payload["alternatives"][0]["strategy_id"] == "aml-official-upgrade-escape"
    assert payload["plan_only"] is True


def test_unknown_current_gen_label_offers_escape_as_alternative():
    result = sus.dispatch_stock_unlock("FR-9.99(260701-S7zz)", "amlogic")
    assert result.strategy_id == "no_strategy"
    assert any(
        a["strategy_id"] == "aml-official-upgrade-escape" for a in result.alternatives
    )


def test_escape_alternative_not_offered_where_it_does_not_apply():
    # pre-lock stock is not locked — nothing to escape
    prelock = sus.dispatch_stock_unlock("2023-11-15", "amlogic")
    assert prelock.strategy_id == "aml-prelock-direct"
    assert prelock.alternatives == ()
    # proven current-gen label already sits in the per-label lane
    proven = sus.dispatch_stock_unlock("FR-1.76(251015-S5ff)", "amlogic")
    assert proven.strategy_id == "aml-current-gen-per-label"
    assert proven.alternatives == ()
    # non-AML families never see the AML escape
    assert sus.dispatch_stock_unlock("2019-07-31 15:11:14", "zynq").alternatives == ()


# --- SSH/SFTP kit rail -------------------------------------------------------


def _fake_elf(machine: int, ei_class: int) -> bytes:
    return (
        b"\x7fELF"
        + bytes([ei_class, 1, 1, 0])
        + b"\x00" * 8
        + b"\x02\x00"
        + struct.pack("<H", machine)
        + b"\x00" * 4
        + b"payload" * 32
    )


@pytest.fixture()
def armhf_kit(tmp_path: Path) -> Path:
    for name in ssh_kit.KIT_REQUIRED:
        (tmp_path / name).write_bytes(_fake_elf(40, 1))
    return tmp_path


def test_kit_manifest_names_the_contract():
    manifest = ssh_kit.expected_kit_manifest()
    assert set(manifest["required"]) == set(ssh_kit.KIT_REQUIRED)
    assert manifest["authorizes_execution"] is False


def test_kit_ready_armhf(armhf_kit: Path):
    report = ssh_kit.inspect_ssh_kit(armhf_kit)
    assert report["verdict"] == "kit_ready"
    assert report["arch"] == "armhf"
    assert report["consistent_arch"] is True
    assert all(item["sha256"] for item in report["files"] if item["present"])


def test_kit_missing_files(armhf_kit: Path):
    (armhf_kit / "gesftpserver").unlink()
    report = ssh_kit.inspect_ssh_kit(armhf_kit)
    assert report["verdict"] == "kit_files_missing"
    assert report["missing"] == ["gesftpserver"]


def test_kit_rejects_non_elf(armhf_kit: Path):
    (armhf_kit / "dropbear").write_bytes(b"#!/bin/sh\n")
    report = ssh_kit.inspect_ssh_kit(armhf_kit)
    assert report["verdict"] == "kit_not_elf"


def test_kit_rejects_mixed_arch(armhf_kit: Path):
    (armhf_kit / "dropbear").write_bytes(_fake_elf(183, 2))
    report = ssh_kit.inspect_ssh_kit(armhf_kit)
    assert report["verdict"] == "kit_arch_mismatch"
    assert report["consistent_arch"] is False


def test_kit_missing_directory():
    report = ssh_kit.inspect_ssh_kit("/nonexistent/kit/dir")
    assert report["verdict"] == "kit_directory_missing"
    assert sorted(report["missing"]) == sorted(ssh_kit.KIT_REQUIRED)


# --- CLI ----------------------------------------------------------------------


def _args(**kwargs):
    defaults = {
        "mode": "plan",
        "label": None,
        "board_family": None,
        "inspect_kit": None,
        "ip": None,
        "user": "root",
        "password": "root",
        "timeout": 6.0,
        "output_format": "json",
    }
    defaults.update(kwargs)
    return argparse.Namespace(**defaults)


def test_cli_list_json(capsys):
    assert cli.run(_args(mode="list")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["kind"] == "stock_unlock_registry"
    assert any(s["strategy_id"] == "aml-current-gen-per-label" for s in payload["strategies"])


def test_cli_plan_json_with_kit(capsys, armhf_kit: Path):
    rc = cli.run(
        _args(
            label="FR-1.104(251202-S19k)",
            board_family="aml",
            inspect_kit=str(armhf_kit),
        )
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["strategy_id"] == "aml-current-gen-per-label"
    assert payload["ssh_kit"]["verdict"] == "kit_ready"
    assert payload["authorizes_execution"] is False


def test_cli_plan_unknown_family_exits_2(capsys):
    assert cli.run(_args(label="2024-01-01", board_family="bogus")) == 2
    assert "unknown board family" in capsys.readouterr().err


def test_cli_plan_table_mentions_evidence(capsys):
    assert cli.run(
        _args(label="2019-07-31 15:11:14", board_family="xil", output_format="table")
    ) == 0
    assert "runme" in capsys.readouterr().out


def test_cli_plan_table_renders_escape_alternative(capsys):
    assert cli.run(
        _args(label="2024-06-01", board_family="amlogic", output_format="table")
    ) == 0
    out = capsys.readouterr().out
    assert "aml-locked-otg-downgrade" in out
    assert "alternative: aml-official-upgrade-escape (operator_gated)" in out


def test_cli_plan_json_carries_alternatives(capsys):
    assert cli.run(_args(label="FR-9.99(260701-S7zz)", board_family="amlogic")) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["strategy_id"] == "no_strategy"
    assert payload["alternatives"][0]["strategy_id"] == "aml-official-upgrade-escape"
    assert payload["alternatives"][0]["status"] == "operator_gated"


# --- probe extractor (pure; no network) ---------------------------------------


def test_label_from_probe_responses_extracts_fr_label_and_family():
    probe = cli.label_from_probe_responses(
        {
            "/cgi-bin/get_system_info.php": (
                '{"api_ver":"1.0","fw_ver":"FR-1.76(251015-S5ff)","platform":"Amlogic"}'
            )
        },
        {},
    )
    assert probe["label"] == "FR-1.76(251015-S5ff)"
    assert probe["board_family_hint"] == "amlogic"
    assert probe["api_generation"] == "php"


def test_label_from_probe_responses_zynq_hint_and_empty_case():
    probe = cli.label_from_probe_responses(
        {"/cgi-bin/get_system_info.cgi": "SYSTEM_VERSION=2019-06-11 kernel=3.14.0-xilinx"},
        {},
    )
    assert probe["label"].startswith("2019-06-11")
    assert probe["board_family_hint"] == "zynq"
    assert probe["api_generation"] == "cgi"
    empty = cli.label_from_probe_responses({}, {"/cgi-bin/get_system_info.cgi": "timeout"})
    assert empty["label"] == ""
    assert empty["endpoints_failed"] == ["/cgi-bin/get_system_info.cgi"]


# --- challenge-session corrections (2026-08-14): the blanket verdicts retired


def test_zynq_per_label_lane_is_third_party_proven_and_plan_only():
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "zynq-current-gen-per-label"
    )
    assert strategy.status == sus.STATUS_RE_PENDING
    payload = {
        "summary": strategy.summary,
        "evidence": strategy.evidence,
        "gates": strategy.gates,
    }
    joined = " ".join(payload.values()).lower()
    # names the third-party proof (ePIC Xilinx kit + VNish Dec-2025 XIL
    # installer) and stays an engineering target, never a runnable claim
    assert "vnish 1.2.7" in joined
    assert "not built" in joined
    assert strategy.to_dict()["authorizes_execution"] is False


def test_cvitek_rail_names_the_desk_proven_foothold_surfaces():
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "cvitek-daemons-bmu-rail"
    )
    assert strategy.status == sus.STATUS_RE_PENDING
    joined = " ".join((strategy.summary, strategy.evidence, strategy.gates)).lower()
    for needle in (
        "daemons", "daemonc", "bitmain.pub", "bitmain-release.pub", "bootos.sh",
        "overlay", "updateporc.sh", "FileParser", "22322", "miner.pem",
        "cityhash64", "0x518", "0x51d", "boot.bin", "devicetree.dtb",
        "uimage", "minerfs.image.gz", "datafile", "ruled out", "0x883b7c5d69fe738b",
        "emulation harness", "merge", "board-uniform", "zynq7007_bhb42xxx",
    ):
        assert needle.lower() in joined, needle
    # the FIP claim is scoped to the BOOT chain, never a blanket
    # "no software path for anyone"
    assert "boot chain" in strategy.summary
    assert "no software path for anyone" not in joined
    assert strategy.to_dict()["authorizes_execution"] is False


def test_cvitek_rail_parser_decode_resolves_foothold_a_and_scopes_b():
    """Sessions 2026-08-14/15: the member-write foothold is closed (fixed
    filename enum, sound RSA chain) and the unquoted system() foothold is
    scoped by the full CGI sweep — no remote web entry, local second
    stage only."""
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "cvitek-daemons-bmu-rail"
    )
    joined = " ".join((strategy.summary, strategy.evidence, strategy.gates)).lower()
    # foothold (a) closed with the decode's reasons
    assert "foothold (a) member-write confusion is ruled out" in joined
    assert "no path traversal" in joined
    assert "no member-controlled names" in joined
    # foothold (b) scoped by the CGI sweep: fixed-shape upload path, no
    # remote web entry, survives only as a local second stage
    assert "foothold (b) now scoped" in joined
    assert "/tmp/$$/update.bmu" in joined
    assert "client-supplied filename is never parsed" in joined
    assert "ruled out as a remote web entry" in joined
    assert "no remote command injection" in joined
    assert "second-stage" in joined
    # the create_log_backup near-miss and its regex-wall consumer
    assert "create_log_backup.cgi" in joined
    assert "s52miner_act" in joined
    # the privilege map: www-data deputy → root server
    assert "www-data" in joined
    # the remote lane is signed-only now
    assert "ecosystem-signed bmu only" in joined
    # the hash binding is decoded with the verified reference value
    assert "cityhash64(subtype)" in joined
    assert "stock cityhash64" in joined
    # the open subtype-string gap is named, not glossed over
    assert "open (named): the exact build-time subtype strings" in joined


def test_cvitek_overlay_persistence_decoded_and_package_contract_built():
    """Session 2026-08-15: the CV overlay persistence model is decoded
    (volatile RAM rootfs — no boot hook exists) and the DCENT package
    contract + desk builder exist with a fail-closed manifest."""
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "cvitek-daemons-bmu-rail"
    )
    joined = " ".join((strategy.summary, strategy.evidence, strategy.gates)).lower()
    # volatile rootfs decode: ramdisk p3, persistent p5/p6/p7, no hook
    assert "volatile ram rootfs" in joined
    assert "p3=minerfs.gz" in joined
    assert "no boot hook" in joined
    assert "zero boot-time exec" in joined
    assert "s03mount" in joined
    # VNish's own unlock IS foothold (b) — the 22322 arg injection
    assert "default unlock is foothold (b)" in joined
    assert "daemonc \\;" in joined
    # re-bootstrap is the decoded persistence model, not a defect
    assert "re-bootstrap" in joined
    assert "phoenix" in joined
    # the DCENT contract + builder exist, payload gated by dcentos
    assert "core/cv_overlay_package.py" in joined
    assert "authorizes_execution=false" in joined
    assert "evidence-only/fail-closed" in joined
    assert "marker guard" in joined
    # the builder module really carries the contract constants it claims
    from dcent_toolbox.core import cv_overlay_package as cop

    assert cop.STAGE_ROOT == "/nvdata/dcentos"
    assert cop.PERSISTENCE_MODEL == "volatile-rootfs-runtime-overlay"
    assert cop.STOCK_PARTITIONS["nvdata_persistent"] == "/dev/mmcblk0p7"


def test_aml_per_label_append_symlink_mechanism_decoded():
    """Session 2026-08-15 Ghidra decode of the held installer's builder:
    the 'append symlink' open is CLOSED — the payload tar carries
    absolute-target symlinks etc→/etc and www→/www, and the AML stock
    corpus being encrypted at rest is the named verification gate."""
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "aml-current-gen-per-label"
    )
    joined = " ".join((strategy.summary, strategy.evidence, strategy.gates)).lower()
    # the byte-level mechanism: absolute-target symlinks + file entries
    assert "'etc'→'/etc'" in joined
    assert "'www'→'/www'" in joined
    assert "bitmain-adv.pub" in joined
    assert "shell.cgi" in joined
    assert "append symlink" in joined
    assert "the 'append symlink' step-named open is closed" in joined
    # the build chain + container generations
    assert "tar into_inner" in joined
    assert "gz finish" in joined
    assert "build bmu a" in joined
    assert "build bmu b v2" in joined
    # the deputy envelope + map
    assert "'{type:root}'" in joined
    assert "daemonconfused" in joined
    assert "updatem" in joined
    assert "augustus" in joined
    assert "stock-side only" in joined
    # per-label set + the stock-side verification gate
    assert "fr-1.104/251202" in joined
    assert "encrypted at rest" in joined
    assert "cannot be desk-verified" in joined
    # clean-room discipline is enforced in the gate
    assert "analysis-only template" in strategy.gates.lower()
    assert strategy.to_dict()["authorizes_execution"] is False


def test_zynq_per_label_apply_rail_decoded():
    """Session 2026-08-15 decode of the held PLAINTEXT XIL stock corpus:
    the whole apply rail (upgrade.cgi → daemonc → updateporc.sh → boot
    Update.sh) plus the per-generation miner-type header encoding are
    desk-verified; the signed BMU lane is closed by key, not by
    ignorance."""
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "zynq-current-gen-per-label"
    )
    joined = " ".join((strategy.summary, strategy.evidence, strategy.gates)).lower()
    # the rail: CGI → confused deputy → staging + marker
    assert "`/usr/sbin/daemonc $file`" in joined
    assert "127.0.0.1:22322" in joined
    assert "update-daemon.c" in joined
    assert "argv[0] dispatch" in joined
    assert "'come on wuhan'" in joined
    assert "foothold (b)" in joined
    assert "updateporc.sh" in joined
    assert "flash_erase /dev/mtd0 0x1b00000" in joined
    # boot apply: openssl chain + CRL revocation + sigImage + mtd map
    assert "crl.tar.gz" in joined
    assert "revocation" in joined
    assert "sigimage" in joined
    assert "7kreserve" in joined
    assert "mtd3" in joined
    assert "mtd1 minerfs" in joined
    # per-label header encoding, verified on held bytes
    assert "raw 's19'" in joined
    assert "cityhash64(/etc/subtype)" in joined
    assert "zynq7007_bhb42xxx" in joined
    assert "0x1def947662ceb57a" in joined
    # the root key fact + the closed lane
    assert "bitmain.pub" in joined
    assert "identical" in joined
    assert "not the s21x-era root key" in joined
    assert "closed by key" in strategy.gates.lower()
    # corpus correction + the third label cross-verified as CVCtrl
    assert "corpus correction" in strategy.gates.lower()
    assert "20210622 is bbctrl" in strategy.gates.lower()
    assert "cv update ramdisk" in strategy.gates.lower()
    assert "0x883b7c5d69fe738b" in joined
    assert "cvctrl_bhb42xxx" in joined
    # the CityHash64 pins are live regression ties to the toolbox parser
    from dcent_toolbox.bmu.parser import city_hash64

    assert city_hash64(b"zynq7007_BHB42XXX") == 0x1def947662ceb57a
    assert city_hash64(b"CVCtrl_BHB42XXX") == 0x883b7c5d69fe738b
    assert strategy.to_dict()["authorizes_execution"] is False


def test_bb_apply_rail_decoded_from_held_sd2nand_bbctrl():
    """Session 2026-08-15 decode of the held BB (AM335x) stock corpus
    (stock-20210622 sd2nand-BBCtrl): the board identity, the full 12-slot
    NAND map, and the LIVE direct-write apply model (no staging volume,
    no marker — unlike XIL) are desk-verified; the BB root key is a
    distinct per-family key, so the signed-BMU lane is closed by key."""
    strategy = next(
        s for s in sus._strategies() if s.strategy_id == "bb-22322-root-privesc"
    )
    assert strategy.status == "ready"
    joined = " ".join((strategy.summary, strategy.evidence, strategy.gates)).lower()
    # board identity from the held dtb + uImage headers
    assert "ti,am335x-bone" in joined
    assert "a335bnlt" in joined
    assert "linux 3.8.13+" in joined
    assert "u-boot 2013.04" in joined
    assert "0x80800000" in joined
    # the rail: CGI → confused deputy → direct NAND writes → reboot actor
    assert "`/usr/sbin/daemonc $file`" in joined
    assert "127.0.0.1:22322" in joined
    assert "update-daemon.c" in joined
    assert "'come on wuhan'" in joined
    assert "updateporc.sh" in joined
    assert "miner_act" in joined
    assert "s52miner_act" in joined
    # the direct-write model and its contrast with the XIL two-stage
    assert "no staging volume, no marker" in joined
    assert "unlike xil" in joined
    # label semantics: hardcoded -s S19 accepts the 'S19j-P' header
    assert "fileparser -s s19" in joined
    assert "'s19j-p'" in joined
    assert "prefix-or-ignored" in joined
    # the full dtb NAND map
    assert "mtd0-3 spl x4 @0x0/0x20000/0x40000/0x60000" in joined
    assert "mtd5 bootenv" in joined
    assert "mtd8 root @0x800000" in joined
    assert "mtd11 nvdata" in joined
    assert "jffs2 mtd9" in joined
    assert "jffs2 mtd11" in joined
    assert "commented dead code" in joined
    assert "volatile" in joined
    # chain + per-family root key: closed by key
    assert "bba5d1c4" in joined
    assert "00b72c28" in joined
    assert "closed by key" in strategy.gates.lower()
    assert "no on-board fallback" in strategy.gates.lower()
    # SD recovery flow shares the one updateporc
    assert "uenv.txt" in joined
    assert "/mnt/mmc/bin/update.bmu" in joined
    assert "/config/mac" in joined
    # stock SSH posture
    assert "dropbear runs -w" in joined
    assert "root's shadow is locked" in joined
    # plan-only discipline
    assert strategy.to_dict()["authorizes_execution"] is False


def test_cvitek_dispatch_still_plan_only_and_names_the_build_gap():
    payload = sus.dispatch_stock_unlock("2024-01-10", "cv").to_dict()
    assert payload["authorizes_execution"] is False
    assert payload["device_contact"] == "none"
    # the payload-side gap is now the dcentos cv1835 promotion gate (the
    # package contract + desk builder exist; the payload does not)
    assert "promotion gate" in payload["summary"]
    assert "cv1835" in payload["summary"]
