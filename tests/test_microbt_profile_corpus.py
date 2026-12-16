# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
import csv
import hashlib
import inspect
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import asdict, fields
from pathlib import Path
from typing import Dict, Mapping, Tuple, Union

import pytest

from dcent_toolbox.core import microbt_kf_profile_evidence as existing_evidence
from dcent_toolbox.parsers import microbt_profile_corpus as subject


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
HELD_PRIMARY = WORKSPACE_ROOT / existing_evidence.H616_DATA_ARTIFACT.path
HELD_BACKUP = (
    WORKSPACE_ROOT / "research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/"
    "imagewty_unpacked/34_data.fex"
)
HELD_BACKUP_SHA256 = "19d427f6d8867350c40550d6267d12665ea323cb79d91440147b2ce8cc2b64bf"
MODEL_SPECS = WORKSPACE_ROOT / "projects/dcentos-whatsminer/docs/model_specs.csv"
MODEL_SPECS_SHA256 = "14e9bd04d00f87185c16257c1bdcd64fcdd227d1392d966807a52c6a79eeb22f"

TreeMember = Union[bytes, subject.SymlinkMember]


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact(
    sha256: str = "0" * 64,
    *,
    path: str = "held/member-map",
    size: int = 0,
    container_format: str = "member-map",
    firmware_version: str = "test",
) -> subject.ArtifactReceipt:
    return subject.ArtifactReceipt(
        path=path,
        size=size,
        sha256=sha256,
        container_format=container_format,
        firmware_version=firmware_version,
    )


def _uniform_miner(miner_type: str, chips: int = 100) -> bytes:
    return (
        "config btminer 'default'\n"
        f"    option miner_type '{miner_type}'\n"
        "    option chip_id '0x1978'\n"
        "    option board_num '3'\n"
        f"    option chip_num '{chips}'\n"
        "    option chip_column_num '5'\n"
    ).encode()


def _synthetic_members() -> Dict[str, TreeMember]:
    return {
        "etc/config/api": b"opaque\x00bytes",
        "etc/config/btminer": subject.SymlinkMember("btminer.default.alpha"),
        "etc/config/btminer.default.alpha": _uniform_miner("DUPLICATE", 100),
        "etc/config/btminer.default.beta": (
            b"config btminer 'default'\n"
            b" option miner_type 'DUPLICATE'\n"
            b" option board_num '4'\n"
            b" option chip_num0 '116'\n"
            b" option chip_num1 '106'\n"
            b" option chip_num2 '116'\n"
            b" option chip_num3 '106'\n"
            b" option chip_column_num '2'\n"
            b"config factory_test 'factory_test'\n"
            b" option pass_cores0 '314'\n"
        ),
        "etc/config/platform/H616.CB6.TEST": b'[common]\nplatform="H616"\n',
        "etc/config/powers.default.duplicate": (
            b'[common]\nversion=2\n[config]\nbin6="first"\nbin6="second"\n[config]\nbin6="third"\n'
        ),
        "etc/config/psu/PTEST_0": b'[common]\nname="PTEST"\nvoltage_boot=1200\n',
        "etc/config/psu/PTEST_ALIAS": subject.SymlinkMember("PTEST_0"),
    }


def test_pure_parser_preserves_all_members_profiles_duplicates_and_topology() -> None:
    members = _synthetic_members()
    corpus = subject.parse_profile_corpus(members, artifact=_artifact())

    assert asdict(corpus.census) == {
        "member_count": 8,
        "opaque_member_count": 2,
        "profile_count": 6,
        "regular_file_count": 6,
        "symlink_count": 2,
        "profile_regular_file_count": 5,
        "profile_symlink_count": 1,
        "miner_profile_count": 2,
        "power_profile_count": 1,
        "psu_profile_count": 2,
        "platform_profile_count": 1,
    }
    assert len(corpus.members) == 8
    assert len(corpus.profiles) == 6

    opaque = next(receipt for receipt in corpus.members if receipt.inner_path == "etc/config/api")
    assert opaque.family is subject.ProfileFamily.OPAQUE
    assert opaque.member_sha256 == _sha256(b"opaque\x00bytes")
    convenience = next(
        receipt for receipt in corpus.members if receipt.inner_path == "etc/config/btminer"
    )
    assert convenience.family is subject.ProfileFamily.OPAQUE
    assert convenience.kind is subject.MemberKind.SYMLINK
    assert convenience.link_target == "btminer.default.alpha"
    assert convenience.resolved_path == "etc/config/btminer.default.alpha"

    alias = corpus.profile_for_exact_path("etc/config/psu/PTEST_ALIAS")
    assert alias is not None
    assert alias.receipt.member_sha256 == _sha256(b"PTEST_0")
    assert alias.receipt.resolved_sha256 == _sha256(members["etc/config/psu/PTEST_0"])
    assert alias.receipt.link_chain == ("etc/config/psu/PTEST_ALIAS",)
    assert alias.option_values("name", section_name="common") == ("PTEST",)
    assert alias.sections[0].options[0].raw_value == '"PTEST"'

    power = corpus.profile_for_exact_path("etc/config/powers.default.duplicate")
    assert power is not None
    assert [section.occurrence for section in power.sections if section.name == "config"] == [0, 1]
    assert power.option_values("bin6", section_name="config") == ("first", "second", "third")
    assert power.raw_bytes == members[power.inner_path]

    matches = corpus.profiles_for_miner_type("DUPLICATE")
    assert tuple(profile.inner_path for profile in matches) == (
        "etc/config/btminer.default.alpha",
        "etc/config/btminer.default.beta",
    )
    assert matches[0].topology is not None
    assert matches[0].topology.shape == "uniform"
    assert matches[0].topology.uniform_chip_count == 100
    assert matches[0].sections[0].options[0].raw_value == "'DUPLICATE'"
    assert matches[0].sections[0].options[0].raw_line == ("    option miner_type 'DUPLICATE'")
    assert matches[1].topology is not None
    assert matches[1].topology.shape == "per_slot"
    assert matches[1].topology.per_slot_chip_counts == (116, 106, 116, 106)


def test_lookup_is_exact_and_manifest_is_mapping_order_independent() -> None:
    members = _synthetic_members()
    forward = subject.parse_profile_corpus(members, artifact=_artifact())
    reverse = subject.parse_profile_corpus(
        dict(reversed(tuple(members.items()))), artifact=_artifact()
    )
    assert forward.config_manifest_sha256 == reverse.config_manifest_sha256
    assert forward.profile_manifest_sha256 == reverse.profile_manifest_sha256
    assert forward.profile_for_exact_path("etc/config/btminer.default.alpha") is not None
    assert forward.profile_for_exact_path("/etc/config/btminer.default.alpha") is None
    assert forward.profile_for_exact_path("btminer.default.alpha") is None
    assert forward.profile_for_exact_path(123) is None  # type: ignore[arg-type]
    assert forward.profiles_for_miner_type("duplicate") == ()
    assert forward.profiles_for_miner_type(123) == ()  # type: ignore[arg-type]


def test_every_hardware_runtime_and_existing_evidence_authority_is_false() -> None:
    authority = subject.parse_profile_corpus(_synthetic_members(), artifact=_artifact()).authority
    assert fields(authority)
    assert all(getattr(authority, descriptor.name) is False for descriptor in fields(authority))
    existing = existing_evidence.EvidenceAuthority()
    for descriptor in fields(existing):
        assert hasattr(authority, descriptor.name)
        assert getattr(authority, descriptor.name) is False


@pytest.mark.parametrize(
    ("members", "message"),
    [
        ({}, "at least one"),
        ({"/etc/config/api": b"x"}, "relative POSIX"),
        ({"etc/config/../api": b"x"}, "unsafe component"),
        ({"etc/other/api": b"x"}, "outside the admitted"),
        ({"etc/config/powers.default.bad": bytearray(b"[x]\na=b\n")}, "exact bytes"),
        ({"etc/config/powers.default.bad": b"[x]\na=\x00b\n"}, "NUL"),
        ({"etc/config/powers.default.bad": b"[x]\n\xff=1\n"}, "ASCII"),
        ({"etc/config/powers.default.bad": b"a=b\n"}, "outside an INI section"),
        ({"etc/config/btminer.default.bad": b"option a 'b'\n"}, "malformed UCI"),
    ],
)
def test_malformed_members_fail_closed(members: Mapping[str, TreeMember], message: str) -> None:
    with pytest.raises((TypeError, subject.ProfileCorpusError), match=message):
        subject.parse_profile_corpus(members, artifact=_artifact())


def test_member_line_section_field_and_total_bounds_fail_closed() -> None:
    with pytest.raises(subject.ProfileCorpusError, match="member exceeds fixed byte"):
        subject.parse_profile_corpus(
            {"etc/config/api": b"x" * (subject.MAX_MEMBER_BYTES + 1)}, artifact=_artifact()
        )

    too_long_line = b"[common]\nkey=" + b"x" * (subject.MAX_LINE_BYTES + 1)
    with pytest.raises(subject.ProfileCorpusError, match="line exceeds"):
        subject.parse_profile_corpus(
            {"etc/config/powers.default.lines": too_long_line}, artifact=_artifact()
        )

    too_many_lines = b"\n".join([b"[common]"] + [b"#"] * subject.MAX_LINES)
    with pytest.raises(subject.ProfileCorpusError, match="line-count"):
        subject.parse_profile_corpus(
            {"etc/config/powers.default.lines": too_many_lines}, artifact=_artifact()
        )

    too_many_sections = b"\n".join(
        f"[section{index}]".encode() for index in range(subject.MAX_SECTIONS + 1)
    )
    with pytest.raises(subject.ProfileCorpusError, match="section-count"):
        subject.parse_profile_corpus(
            {"etc/config/powers.default.sections": too_many_sections}, artifact=_artifact()
        )

    too_many_fields = b"\n".join(
        [b"[common]"] + [f"key{index}=value".encode() for index in range(subject.MAX_FIELDS + 1)]
    )
    with pytest.raises(subject.ProfileCorpusError, match="field-count"):
        subject.parse_profile_corpus(
            {"etc/config/powers.default.fields": too_many_fields}, artifact=_artifact()
        )

    too_many_members = {
        f"etc/config/opaque{index}": b"" for index in range(subject.MAX_MEMBERS + 1)
    }
    with pytest.raises(subject.ProfileCorpusError, match="member-count"):
        subject.parse_profile_corpus(too_many_members, artifact=_artifact())

    large_opaque_members = {
        f"etc/config/opaque{index}": b"x" * subject.MAX_MEMBER_BYTES
        for index in range(subject.MAX_TOTAL_BYTES // subject.MAX_MEMBER_BYTES + 1)
    }
    with pytest.raises(subject.ProfileCorpusError, match="total-byte"):
        subject.parse_profile_corpus(large_opaque_members, artifact=_artifact())


@pytest.mark.parametrize(
    "option_line",
    [
        f"option board_num '{subject.MAX_BOARD_SLOTS + 1}'",
        f"option chip_num '{subject.MAX_CHIPS_PER_BOARD + 1}'",
        f"option chip_column_num '{subject.MAX_CHIP_COLUMNS + 1}'",
        f"option chip_num0 '{subject.MAX_CHIPS_PER_BOARD + 1}'",
        "option chip_num100000000 '1'",
        f"option board_num '{'9' * 1_000}'",
    ],
)
def test_topology_numeric_amplification_fails_before_allocation(
    option_line: str,
) -> None:
    payload = f"config btminer 'default'\n    {option_line}\n".encode()
    with pytest.raises(subject.ProfileCorpusError, match="fixed numeric bound"):
        subject.parse_profile_corpus(
            {"etc/config/btminer.default.amplification": payload},
            artifact=_artifact(),
        )


@pytest.mark.parametrize("target", ["../target", "/etc/config/target", ".", "a\\b"])
def test_unsafe_link_targets_fail_closed(target: str) -> None:
    members: Dict[str, TreeMember] = {
        "etc/config/psu/link": subject.SymlinkMember(target),
        "etc/config/psu/target": b"[common]\nname=target\n",
    }
    with pytest.raises(subject.ProfileCorpusError, match="link target"):
        subject.parse_profile_corpus(members, artifact=_artifact())


def test_missing_cross_family_cycle_and_depth_links_fail_closed() -> None:
    with pytest.raises(subject.ProfileCorpusError, match="absent"):
        subject.parse_profile_corpus(
            {"etc/config/psu/link": subject.SymlinkMember("missing")}, artifact=_artifact()
        )

    with pytest.raises(subject.ProfileCorpusError, match="crosses profile-family"):
        subject.parse_profile_corpus(
            {
                "etc/config/powers.default.link": subject.SymlinkMember("btminer.default.target"),
                "etc/config/btminer.default.target": _uniform_miner("TARGET"),
            },
            artifact=_artifact(),
        )

    with pytest.raises(subject.ProfileCorpusError, match="cycle"):
        subject.parse_profile_corpus(
            {
                "etc/config/psu/a": subject.SymlinkMember("b"),
                "etc/config/psu/b": subject.SymlinkMember("a"),
            },
            artifact=_artifact(),
        )

    deep_members: Dict[str, TreeMember] = {
        f"etc/config/psu/link{index}": subject.SymlinkMember(f"link{index + 1}")
        for index in range(subject.MAX_LINK_DEPTH + 1)
    }
    deep_members[f"etc/config/psu/link{subject.MAX_LINK_DEPTH + 1}"] = b"[common]\nname=target\n"
    with pytest.raises(subject.ProfileCorpusError, match="depth"):
        subject.parse_profile_corpus(deep_members, artifact=_artifact())


def test_artifact_receipt_is_strict_and_parser_source_has_no_io_surface() -> None:
    artifact = _artifact()
    assert artifact.caller_supplied is True
    assert artifact.verified_by_parser is False

    with pytest.raises(subject.ProfileCorpusError, match="lowercase hexadecimal"):
        subject.parse_profile_corpus({"etc/config/api": b"x"}, artifact=_artifact("A" * 64))
    with pytest.raises(subject.ProfileCorpusError, match="non-negative"):
        subject.parse_profile_corpus({"etc/config/api": b"x"}, artifact=_artifact(size=-1))
    overlong_receipts = (
        _artifact(path="\N{LATIN SMALL LETTER E WITH ACUTE}" * 2_049),
        _artifact(container_format="c" * (subject.MAX_ARTIFACT_CONTAINER_BYTES + 1)),
        _artifact(firmware_version="v" * (subject.MAX_ARTIFACT_VERSION_BYTES + 1)),
    )
    for overlong in overlong_receipts:
        with pytest.raises(subject.ProfileCorpusError, match="fixed byte bound"):
            subject.parse_profile_corpus({"etc/config/api": b"x"}, artifact=overlong)
    with pytest.raises(subject.ProfileCorpusError, match="valid UTF-8"):
        subject.parse_profile_corpus(
            {"etc/config/api": b"x"},
            artifact=_artifact(firmware_version="\ud800"),
        )

    source = inspect.getsource(subject)
    tree = ast.parse(source)
    imported_roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots == {
        "__future__",
        "dataclasses",
        "enum",
        "hashlib",
        "posixpath",
        "shlex",
        "typing",
    }
    forbidden_calls = {
        "connect",
        "create_connection",
        "ioctl",
        "open",
        "popen",
        "read",
        "read_bytes",
        "read_text",
        "recv",
        "run",
        "send",
        "socket",
        "system",
        "write",
        "write_bytes",
        "write_text",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr.lower() not in forbidden_calls
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"open", "exec", "eval", "compile", "__import__"}


def _wsl_path(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    if not drive:
        raise RuntimeError(f"cannot translate path to WSL: {resolved}")
    tail = resolved.as_posix().split(":", 1)[1].lstrip("/")
    return f"/mnt/{drive}/{tail}"


def _debugfs(partition: Path, command: str, *, capability_probe: bool = False) -> str:
    if os.name == "nt":
        if shutil.which("wsl") is None:
            pytest.skip("held ext4 KAT requires WSL debugfs on Windows")
        args = [
            "wsl",
            "-e",
            "/usr/sbin/debugfs",
            "-R",
            command,
            _wsl_path(partition),
        ]
    else:
        binary = shutil.which("debugfs")
        if binary is None:
            pytest.skip("held ext4 KAT requires debugfs")
        args = [binary, "-R", command, str(partition)]
    result = subprocess.run(args, check=False, capture_output=True, timeout=30)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")
        if capability_probe:
            pytest.skip(f"debugfs unavailable for held ext4 KAT: {detail.strip()}")
        pytest.fail(f"debugfs failed for {command!r}: {detail.strip()}")
    return result.stdout.decode("utf-8", errors="strict")


def _list_debugfs_directory(partition: Path, directory: str) -> Tuple[Tuple[str, int], ...]:
    output = _debugfs(partition, f"ls -l -p {directory}", capability_probe=True)
    entries = []
    for line in output.splitlines():
        parts = line.split("/")
        if len(parts) < 7 or not parts[1].isdigit() or not parts[2].isdigit():
            continue
        name = parts[5]
        if name in {".", ".."}:
            continue
        entries.append((name, int(parts[2], 8)))
    return tuple(entries)


def _extract_config_tree(partition: Path) -> Dict[str, TreeMember]:
    with tempfile.TemporaryDirectory(prefix="dcent-microbt-profile-") as temp_dir:
        destination = Path(temp_dir) / "rdump"
        destination.mkdir()
        debugfs_destination = _wsl_path(destination) if os.name == "nt" else str(destination)
        _debugfs(
            partition,
            f'rdump /etc/config "{debugfs_destination}"',
            capability_probe=True,
        )
        extracted_root = destination / "config"
        if not extracted_root.is_dir():
            pytest.fail("debugfs rdump did not materialize /etc/config")

        modes = {}
        queue = ["/etc/config"]
        while queue:
            directory = queue.pop(0)
            for name, mode in _list_debugfs_directory(partition, directory):
                absolute = f"{directory}/{name}"
                if stat.S_ISDIR(mode):
                    queue.append(absolute)
                    continue
                modes[absolute.lstrip("/")] = mode

        members: Dict[str, TreeMember] = {}
        for inner_path, mode in sorted(modes.items()):
            if stat.S_ISLNK(mode):
                output = _debugfs(partition, f"stat /{inner_path}")
                match = re.search(r'^Fast link dest: "([^"]+)"$', output, flags=re.MULTILINE)
                if match is None:
                    pytest.fail(f"debugfs did not report fast-link target for {inner_path}")
                members[inner_path] = subject.SymlinkMember(match.group(1))
                continue
            if not stat.S_ISREG(mode):
                pytest.fail(f"unexpected non-directory config inode type: {inner_path}")
            relative = Path(*inner_path.split("/")[2:])
            members[inner_path] = (extracted_root / relative).read_bytes()
        return members


@pytest.fixture(scope="module")
def held_corpora() -> Tuple[subject.MicrobtProfileCorpus, subject.MicrobtProfileCorpus]:
    if not HELD_PRIMARY.is_file() or not HELD_BACKUP.is_file():
        pytest.skip("held H616 A/B data partitions are not present")
    assert HELD_PRIMARY.stat().st_size == existing_evidence.H616_DATA_ARTIFACT.size
    assert _sha256_path(HELD_PRIMARY) == existing_evidence.H616_DATA_ARTIFACT.sha256
    assert HELD_BACKUP.stat().st_size == 8_388_608
    assert _sha256_path(HELD_BACKUP) == HELD_BACKUP_SHA256

    primary_members = _extract_config_tree(HELD_PRIMARY)
    backup_members = _extract_config_tree(HELD_BACKUP)
    existing = existing_evidence.H616_DATA_ARTIFACT
    primary_artifact = subject.ArtifactReceipt(
        path=existing.path,
        size=existing.size,
        sha256=existing.sha256,
        container_format=existing.container_format,
        firmware_version=existing.firmware_version,
    )
    backup_artifact = subject.ArtifactReceipt(
        path=str(HELD_BACKUP.relative_to(WORKSPACE_ROOT)).replace("\\", "/"),
        size=HELD_BACKUP.stat().st_size,
        sha256=HELD_BACKUP_SHA256,
        container_format="ext4",
        firmware_version=existing.firmware_version,
    )
    return (
        subject.parse_profile_corpus(primary_members, artifact=primary_artifact),
        subject.parse_profile_corpus(backup_members, artifact=backup_artifact),
    )


def test_held_full_tree_and_profile_subset_census_and_ab_manifest_equality(
    held_corpora: Tuple[subject.MicrobtProfileCorpus, subject.MicrobtProfileCorpus],
) -> None:
    primary, backup = held_corpora
    expected = {
        "member_count": 556,
        "opaque_member_count": 40,
        "profile_count": 516,
        "regular_file_count": 538,
        "symlink_count": 18,
        "profile_regular_file_count": 499,
        "profile_symlink_count": 17,
        "miner_profile_count": 229,
        "power_profile_count": 229,
        "psu_profile_count": 35,
        "platform_profile_count": 23,
    }
    assert asdict(primary.census) == expected
    assert asdict(backup.census) == expected
    convenience = next(
        receipt for receipt in primary.members if receipt.inner_path == "etc/config/btminer"
    )
    assert convenience.family is subject.ProfileFamily.OPAQUE
    assert convenience.kind is subject.MemberKind.SYMLINK
    assert convenience.link_target == "btminer.default.common"
    assert primary.config_manifest_sha256 == backup.config_manifest_sha256
    assert primary.profile_manifest_sha256 == backup.profile_manifest_sha256


def test_held_parser_reconciles_existing_evidence_without_a_second_truth_source(
    held_corpora: Tuple[subject.MicrobtProfileCorpus, subject.MicrobtProfileCorpus],
) -> None:
    primary, _ = held_corpora
    census = existing_evidence.H616_DATA_CENSUS
    assert (
        primary.census.miner_profile_count,
        primary.census.power_profile_count,
        primary.census.psu_profile_count,
        primary.census.platform_profile_count,
    ) == (
        census.btminer_profile_count,
        census.power_curve_profile_count,
        census.psu_profile_count,
        census.platform_profile_count,
    )
    assert (
        tuple(
            profile.inner_path
            for profile in primary.profiles
            if profile.family is subject.ProfileFamily.PSU
        )
        == existing_evidence.PSU_PROFILE_PATHS
    )
    assert (
        tuple(
            profile.inner_path
            for profile in primary.profiles
            if profile.family is subject.ProfileFamily.PLATFORM
        )
        == existing_evidence.PLATFORM_PROFILE_PATHS
    )

    chip_counts = {}
    for profile in primary.profiles:
        if profile.family is not subject.ProfileFamily.MINER:
            continue
        chip_id = profile.option_values("chip_id", section_type="btminer")
        assert len(chip_id) == 1
        chip_counts[chip_id[0]] = chip_counts.get(chip_id[0], 0) + 1
    assert tuple(sorted(chip_counts.items())) == census.chip_id_counts

    for observation in existing_evidence.SELECTED_KF1978_PROFILES:
        parsed = primary.profile_for_exact_path(observation.inner_path)
        assert parsed is not None
        assert parsed.miner_type == observation.miner_type
        for key, value in observation.raw_options:
            assert parsed.option_values(key, section_type="btminer") == (value,)


def test_held_member_hashes_baud_conflicts_duplicates_and_per_slot_topology(
    held_corpora: Tuple[subject.MicrobtProfileCorpus, subject.MicrobtProfileCorpus],
) -> None:
    primary, _ = held_corpora
    expected_hashes = {
        "etc/config/btminer.default.m60s.vk10": (
            313,
            "3c733e2b096f488d21ea22da10feb93d39868a9806bfff22905cadcb67f46fb6",
        ),
        "etc/config/btminer.default.m56s++.vk40": (
            559,
            "e2e43cdcc1690070f5ae3f3075dacd4932cbe2ab08e7dec9ee3b0031f1b0ab56",
        ),
        "etc/config/btminer.default.m56s++.vk50": (
            559,
            "161bd54ceab483996829b4fca7f054c106bb5366f17e3a2c7ea958a11cc0e65d",
        ),
        "etc/config/btminer.default.m33s+.vh30": (
            852,
            "951fa8a6d6b0be4db48f08921e15e57a7101a4afaba087ac2e1bdc3d96e8e5a6",
        ),
        "etc/config/powers.default.m30s.vf20": (
            4861,
            "f5a5a4034d9ee02bf6bbb2a64eb917f8ecc9bec26b0b98c855b5256725a33139",
        ),
        "etc/config/psu/P467B_0": (
            336,
            "b1f21ce6364060a289b41fef3479dabcf29afe8ff94aa3b1d4e8b7e1c520a652",
        ),
        "etc/config/platform/H616.CB6.V10": (
            727,
            "58978987c50dec2b358e31ae8f597ce19a777feda127b055359fd0a1ef36a4d3",
        ),
    }
    for inner_path, (size, expected_sha256) in expected_hashes.items():
        profile = primary.profile_for_exact_path(inner_path)
        assert profile is not None
        assert profile.receipt.member_size == size
        assert profile.receipt.member_sha256 == expected_sha256

    assert _sha256_path(MODEL_SPECS) == MODEL_SPECS_SHA256
    with MODEL_SPECS.open(newline="", encoding="utf-8") as stream:
        csv_rows = {row["Model"]: row for row in csv.DictReader(stream)}
    for suffix, miner_type in (("vk40", "M56S++VK40"), ("vk50", "M56S++VK50")):
        profile = primary.profile_for_exact_path(f"etc/config/btminer.default.m56s++.{suffix}")
        assert profile is not None
        assert profile.miner_type == miner_type
        assert profile.option_values("baud_rate", section_type="btminer") == ("12000000",)
        assert csv_rows[miner_type]["Baud_Rate"] == "6000000"

    power = primary.profile_for_exact_path("etc/config/powers.default.m30s.vf20")
    assert power is not None
    assert power.option_values("bin6v1_A", section_name="config") == (
        "799 1350 9999 -1 74 97 0000 39.0",
        "799 1360 9999 -1 74 97 0000 39.0",
    )
    assert power.option_values("bin6v1_D", section_name="config") == (
        "799 1350 9999 -1 72 97 0000 39.0",
        "799 1360 9999 -1 72 97 0000 39.0",
    )
    assert power.option_values("bin6v1_G", section_name="config") == (
        "799 1350 9999 -1 70 97 0000 39.0",
        "799 1360 9999 -1 70 97 0000 39.0",
    )

    m33 = primary.profile_for_exact_path("etc/config/btminer.default.m33s+.vh30")
    assert m33 is not None and m33.topology is not None
    assert m33.topology.shape == "per_slot"
    assert m33.topology.board_count == 4
    assert m33.topology.uniform_chip_count is None
    assert m33.topology.per_slot_chip_counts == (116, 106, 116, 106)


def test_held_miner_type_ambiguity_returns_every_exact_path(
    held_corpora: Tuple[subject.MicrobtProfileCorpus, subject.MicrobtProfileCorpus],
) -> None:
    primary, _ = held_corpora
    ambiguous = {}
    for profile in primary.profiles:
        if profile.miner_type is not None:
            ambiguous.setdefault(profile.miner_type, []).append(profile.inner_path)
    ambiguous = {name: tuple(paths) for name, paths in ambiguous.items() if len(paths) > 1}
    assert set(ambiguous) == {"M31SV20", "M31SV30", "M31SVE10", "M53S++VK30", "M53S+VK30"}
    for miner_type, paths in ambiguous.items():
        assert (
            tuple(profile.inner_path for profile in primary.profiles_for_miner_type(miner_type))
            == paths
        )
    assert primary.profiles_for_miner_type("M60S") == ()
