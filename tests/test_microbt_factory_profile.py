# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import sys

import ast
import hashlib
import inspect
import os
import shutil
import subprocess
import tempfile
from collections import Counter
from dataclasses import fields, replace
from pathlib import Path
from typing import Tuple

import pytest

from dcent_toolbox.core import microbt_kf_profile_evidence as held_evidence
from dcent_toolbox.parsers import microbt_factory_profile as subject
from dcent_toolbox.parsers import microbt_profile_corpus as corpus_parser


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
HELD_DATA = WORKSPACE_ROOT / held_evidence.H616_DATA_ARTIFACT.path
HELD_DATA_SHA256 = "829a2b192e9a57d43029f77d67dad602b8df2eb60483ad1830d35e5c02e538f4"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_path(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact() -> corpus_parser.ArtifactReceipt:
    return corpus_parser.ArtifactReceipt(
        path="caller-held/member-map",
        size=0,
        sha256="0" * 64,
        container_format="member-map",
        firmware_version="test",
    )


def _profile(
    payload: bytes,
    path: str = "etc/config/btminer.default.exact",
) -> Tuple[corpus_parser.MicrobtProfileCorpus, corpus_parser.ParsedProfile]:
    parsed = corpus_parser.parse_profile_corpus({path: payload}, artifact=_artifact())
    profile = parsed.profile_for_exact_path(path)
    assert profile is not None
    return parsed, profile


def test_active_commented_absent_and_raw_provenance_are_preserved() -> None:
    payload = (
        b"config btminer 'default'\n"
        b" option miner_type 'EXACT'\n"
        b" option board_num '3'\n"
        b" option chip_num '1'\n"
        b"config factory_test 'factory_test'\n"
        b" option cool_temp '38'\n"
        b" # option freq_target '300'\n"
        b" # explanatory prose remains raw-only\n"
    )
    corpus, profile = _profile(payload)
    result = subject.inspect_factory_profile(corpus, profile, exact_inner_path=profile.inner_path)

    assert result.source_inner_path == "etc/config/btminer.default.exact"
    assert result.parent_artifact_receipt is corpus.artifact
    assert result.parent_artifact_receipt.caller_supplied is True
    assert result.parent_artifact_receipt.verified_by_parser is False
    assert result.source_config_manifest_sha256 == corpus.config_manifest_sha256
    assert result.source_profile_manifest_sha256 == corpus.profile_manifest_sha256
    assert result.source_member_kind is corpus_parser.MemberKind.FILE
    assert result.source_member_size == len(payload)
    assert result.source_member_sha256 == _sha256(payload)
    assert result.source_resolved_path == result.source_inner_path
    assert result.source_resolved_size == len(payload)
    assert result.source_resolved_sha256 == _sha256(payload)
    assert result.source_raw_bytes is payload
    assert result.source_raw_bytes_sha256 == _sha256(payload)
    assert result.source_miner_type_observation == "EXACT"
    assert result.has_factory_section is True

    section = result.factory_sections[0]
    assert (section.name, section.occurrence, section.line_number) == ("factory_test", 0, 5)
    assert section.raw_header == "config factory_test 'factory_test'"
    assert tuple((line.line_number, line.raw_line) for line in section.raw_lines) == (
        (5, "config factory_test 'factory_test'"),
        (6, " option cool_temp '38'"),
        (7, " # option freq_target '300'"),
        (8, " # explanatory prose remains raw-only"),
    )

    active = result.field("cool_temp")
    assert active.presence is subject.FactoryFieldPresence.ACTIVE
    assert len(active.active_options) == 1
    assert active.active_options[0] == subject.FactoryOptionObservation(
        key="cool_temp",
        value="38",
        raw_value="'38'",
        raw_line=" option cool_temp '38'",
        line_number=6,
        state=subject.FactoryOptionState.ACTIVE,
    )
    assert active.commented_options == ()

    commented = result.field("freq_target")
    assert commented.presence is subject.FactoryFieldPresence.COMMENTED
    assert commented.active_options == ()
    assert commented.commented_options[0].value == "300"
    assert commented.commented_options[0].raw_value == "'300'"
    assert commented.commented_options[0].raw_line == " # option freq_target '300'"
    assert commented.commented_options[0].line_number == 7

    absent = result.field("pass_cores0")
    assert absent.presence is subject.FactoryFieldPresence.ABSENT
    assert absent.active_options == ()
    assert absent.commented_options == ()
    assert tuple(field.key for field in result.observed_fields) == ("cool_temp", "freq_target")
    for observation in (active, commented, absent):
        assert observation.units_inferred is False
        assert observation.default_inferred is False
        assert observation.pass_fail_semantics_inferred is False


def test_duplicates_and_mixed_state_are_not_collapsed() -> None:
    corpus, profile = _profile(
        b"config btminer 'default'\n"
        b" option miner_type 'EXACT'\n"
        b"config factory_test 'first'\n"
        b" option repeated '1'\n"
        b" option repeated '2'\n"
        b"config factory_test 'second'\n"
        b" #option repeated '3'\n"
        b" option other '4'\n"
    )
    result = subject.inspect_factory_profile(corpus, profile, exact_inner_path=profile.inner_path)
    repeated = result.field("repeated")

    assert len(result.factory_sections) == 2
    assert tuple(section.occurrence for section in result.factory_sections) == (0, 0)
    assert repeated.presence is subject.FactoryFieldPresence.ACTIVE_AND_COMMENTED
    assert tuple(option.value for option in repeated.active_options) == ("1", "2")
    assert tuple(option.value for option in repeated.commented_options) == ("3",)
    assert tuple(option.line_number for option in repeated.active_options) == (4, 5)
    assert tuple(option.line_number for option in repeated.commented_options) == (7,)


def test_profile_without_factory_section_reports_literal_absence() -> None:
    corpus, profile = _profile(
        b"config btminer 'default'\n"
        b" option miner_type 'M56S++VK10'\n"
        b" option chip_id '0x1978'\n"
        b" option board_num '4'\n"
        b" option chip_num '160'\n"
    )
    result = subject.inspect_factory_profile(corpus, profile, exact_inner_path=profile.inner_path)
    assert result.has_factory_section is False
    assert result.factory_sections == ()
    assert result.observed_fields == ()
    assert result.field("cool_temp").presence is subject.FactoryFieldPresence.ABSENT


def test_exact_path_type_and_raw_profile_provenance_fail_closed() -> None:
    corpus, profile = _profile(
        b"config btminer 'default'\n"
        b" option miner_type 'EXACT'\n"
        b"config factory_test 'factory_test'\n"
        b" option observed '1'\n"
    )
    for wrong_path in (
        "etc/config/btminer.default.other",
        "/etc/config/btminer.default.exact",
        "EXACT",
        "",
    ):
        with pytest.raises(subject.FactoryProfileInspectionError, match="exact_inner_path"):
            subject.inspect_factory_profile(corpus, profile, exact_inner_path=wrong_path)
    with pytest.raises(subject.FactoryProfileInspectionError, match="exact_inner_path"):
        subject.inspect_factory_profile(corpus, profile, exact_inner_path=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="exact ParsedProfile"):
        subject.inspect_factory_profile(
            corpus,
            object(),  # type: ignore[arg-type]
            exact_inner_path=profile.inner_path,
        )
    with pytest.raises(TypeError, match="exact MicrobtProfileCorpus"):
        subject.inspect_factory_profile(
            object(),  # type: ignore[arg-type]
            profile,
            exact_inner_path=profile.inner_path,
        )

    forged_sections = replace(profile, sections=())
    with pytest.raises(subject.FactoryProfileInspectionError, match="exact object"):
        subject.inspect_factory_profile(
            corpus,
            forged_sections,
            exact_inner_path=profile.inner_path,
        )
    forged_receipt = replace(
        profile,
        receipt=replace(profile.receipt, resolved_sha256="f" * 64),
    )
    with pytest.raises(subject.FactoryProfileInspectionError, match="exact object"):
        subject.inspect_factory_profile(
            corpus,
            forged_receipt,
            exact_inner_path=profile.inner_path,
        )

    forged_corpus_receipt = replace(
        profile.receipt,
        member_size=profile.receipt.member_size + 1,
    )
    forged_corpus_profile = replace(profile, receipt=forged_corpus_receipt)
    forged_corpus = replace(
        corpus,
        members=(forged_corpus_receipt,),
        profiles=(forged_corpus_profile,),
        config_manifest_sha256=subject._receipt_manifest_sha256((forged_corpus_receipt,)),
        profile_manifest_sha256=subject._receipt_manifest_sha256((forged_corpus_receipt,)),
    )
    with pytest.raises(subject.FactoryProfileInspectionError, match="regular-file member"):
        subject.inspect_factory_profile(
            forged_corpus,
            forged_corpus_profile,
            exact_inner_path=profile.inner_path,
        )

    forged_manifest = replace(corpus, config_manifest_sha256="0" * 64)
    with pytest.raises(subject.FactoryProfileInspectionError, match="manifest is inconsistent"):
        subject.inspect_factory_profile(
            forged_manifest,
            forged_manifest.profiles[0],
            exact_inner_path=profile.inner_path,
        )

    forged_parent_receipt = replace(
        corpus,
        artifact=replace(corpus.artifact, sha256="A" * 64),
    )
    with pytest.raises(corpus_parser.ProfileCorpusError, match="lowercase hexadecimal"):
        subject.inspect_factory_profile(
            forged_parent_receipt,
            forged_parent_receipt.profiles[0],
            exact_inner_path=profile.inner_path,
        )


def test_symlink_profile_provenance_is_explicitly_out_of_scope() -> None:
    payload = (
        b"config btminer 'default'\n"
        b" option miner_type 'TARGET'\n"
        b"config factory_test 'factory_test'\n"
        b" option observed '1'\n"
    )
    corpus = corpus_parser.parse_profile_corpus(
        {
            "etc/config/btminer.default.alias": corpus_parser.SymlinkMember(
                "btminer.default.target"
            ),
            "etc/config/btminer.default.target": payload,
        },
        artifact=_artifact(),
    )
    alias = corpus.profile_for_exact_path("etc/config/btminer.default.alias")
    assert alias is not None
    assert alias.receipt.kind is corpus_parser.MemberKind.SYMLINK
    with pytest.raises(subject.FactoryProfileInspectionError, match="regular-file"):
        subject.inspect_factory_profile(corpus, alias, exact_inner_path=alias.inner_path)


def test_malformed_commented_options_and_query_keys_fail_closed() -> None:
    malformed_corpus, malformed = _profile(
        b"config btminer 'default'\n"
        b" option miner_type 'EXACT'\n"
        b"config factory_test 'factory_test'\n"
        b" #option only_a_key\n"
    )
    with pytest.raises(subject.FactoryProfileInspectionError, match="one exact UCI option"):
        subject.inspect_factory_profile(
            malformed_corpus,
            malformed,
            exact_inner_path=malformed.inner_path,
        )

    bad_quote_corpus, bad_quote = _profile(
        b"config btminer 'default'\n"
        b" option miner_type 'EXACT'\n"
        b"config factory_test 'factory_test'\n"
        b" #option key 'unterminated\n"
    )
    with pytest.raises(subject.FactoryProfileInspectionError, match="malformed UCI quoting"):
        subject.inspect_factory_profile(
            bad_quote_corpus,
            bad_quote,
            exact_inner_path=bad_quote.inner_path,
        )

    good_corpus, good_profile = _profile(b"config btminer 'default'\n option miner_type 'EXACT'\n")
    good = subject.inspect_factory_profile(
        good_corpus,
        good_profile,
        exact_inner_path="etc/config/btminer.default.exact",
    )
    for bad_key in ("", "\N{LATIN SMALL LETTER E WITH ACUTE}", "x" * 4_097, 1):
        with pytest.raises(subject.FactoryProfileInspectionError):
            good.field(bad_key)  # type: ignore[arg-type]


def test_all_action_authority_and_all_semantic_inference_stay_false() -> None:
    corpus, profile = _profile(
        b"config btminer 'default'\n"
        b" option miner_type 'EXACT'\n"
        b"config factory_test 'factory_test'\n"
        b" option pass_cores0 '314'\n"
    )
    result = subject.inspect_factory_profile(corpus, profile, exact_inner_path=profile.inner_path)

    authority_fields = fields(result.authority)
    assert len(authority_fields) == 19
    assert all(getattr(result.authority, item.name) is False for item in authority_fields)
    result_fields = {item.name: item for item in fields(result)}
    assert result_fields["authority"].init is False

    constructor_values = {
        item.name: getattr(result, item.name) for item in fields(result) if item.init
    }
    with pytest.raises(TypeError, match="unexpected keyword argument 'authority'"):
        subject.FactoryProfileInspection(
            **constructor_values,
            authority=object(),  # type: ignore[arg-type]
        )
    replace_error = TypeError if sys.version_info >= (3, 13) else ValueError
    with pytest.raises(replace_error, match="init=False"):
        replace(result, authority=object())  # type: ignore[arg-type]
    assert result.units_inferred is False
    assert result.defaults_inferred is False
    assert result.pass_fail_semantics_inferred is False
    assert result.executable_steps_recovered is False


def test_adapter_inherits_parser_bounds_and_has_no_io_or_executor_surface() -> None:
    with pytest.raises(corpus_parser.ProfileCorpusError, match="member exceeds fixed byte"):
        _profile(b"x" * (corpus_parser.MAX_MEMBER_BYTES + 1))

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
        "dcent_toolbox",
        "enum",
        "hashlib",
        "shlex",
        "typing",
    }
    forbidden_names = {
        "connect",
        "create_connection",
        "exec",
        "ioctl",
        "open",
        "popen",
        "read",
        "recv",
        "run",
        "send",
        "socket",
        "system",
        "write",
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr.lower() not in forbidden_names
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden_names | {"eval", "compile", "__import__"}


def _wsl_path(path: Path) -> str:
    resolved = path.resolve()
    drive = resolved.drive.rstrip(":").lower()
    if not drive:
        raise RuntimeError(f"cannot translate path to WSL: {resolved}")
    tail = resolved.as_posix().split(":", 1)[1].lstrip("/")
    return f"/mnt/{drive}/{tail}"


def _debugfs_rdump(partition: Path, destination: Path) -> None:
    if os.name == "nt":
        if shutil.which("wsl") is None:
            pytest.skip("held ext4 factory-profile KAT requires WSL debugfs on Windows")
        args = [
            "wsl",
            "-e",
            "/usr/sbin/debugfs",
            "-R",
            f'rdump /etc/config "{_wsl_path(destination)}"',
            _wsl_path(partition),
        ]
    else:
        debugfs = shutil.which("debugfs")
        if debugfs is None:
            pytest.skip("held ext4 factory-profile KAT requires debugfs")
        args = [debugfs, "-R", f'rdump /etc/config "{destination}"', str(partition)]
    result = subprocess.run(args, check=False, capture_output=True, timeout=30)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace")
        pytest.skip(f"debugfs unavailable for held factory-profile KAT: {detail.strip()}")


@pytest.fixture(scope="module")
def held_miner_profiles() -> corpus_parser.MicrobtProfileCorpus:
    if not HELD_DATA.is_file():
        pytest.skip("held H616 32_data.fex is not present")
    assert HELD_DATA.stat().st_size == 8_388_608
    assert _sha256_path(HELD_DATA) == HELD_DATA_SHA256
    with tempfile.TemporaryDirectory(prefix="dcent-microbt-factory-") as temp_dir:
        destination = Path(temp_dir) / "rdump"
        destination.mkdir()
        _debugfs_rdump(HELD_DATA, destination)
        config = destination / "config"
        members = {
            f"etc/config/{path.name}": path.read_bytes()
            for path in sorted(config.glob("btminer.default.*"))
            if path.is_file()
        }
    assert len(members) == 229
    artifact = held_evidence.H616_DATA_ARTIFACT
    parsed = corpus_parser.parse_profile_corpus(
        members,
        artifact=corpus_parser.ArtifactReceipt(
            path=artifact.path,
            size=artifact.size,
            sha256=artifact.sha256,
            container_format=artifact.container_format,
            firmware_version=artifact.firmware_version,
        ),
    )
    assert parsed.census.miner_profile_count == 229
    return parsed


def test_held_h616_factory_census_and_exact_kf1978_kats(
    held_miner_profiles: corpus_parser.MicrobtProfileCorpus,
) -> None:
    profiles = held_miner_profiles.profiles
    inspections = tuple(
        subject.inspect_factory_profile(
            held_miner_profiles,
            profile,
            exact_inner_path=profile.inner_path,
        )
        for profile in profiles
    )
    assert len(inspections) == 229
    assert sum(item.has_factory_section for item in inspections) == 173

    expected_presence = {
        "cool_temp": (173, 0, 56),
        "cooling_after_test": (172, 0, 57),
        "pre_heat_temp": (172, 0, 57),
        "freq_target": (0, 172, 57),
        "pass_cores0": (172, 0, 57),
        "pass_cores1": (172, 0, 57),
        "pass_cores2": (172, 0, 57),
        "btminer_test": (24, 0, 205),
    }
    for key, (active, commented, absent) in expected_presence.items():
        counts = Counter(item.field(key).presence for item in inspections)
        assert counts[subject.FactoryFieldPresence.ACTIVE] == active
        assert counts[subject.FactoryFieldPresence.COMMENTED] == commented
        assert counts[subject.FactoryFieldPresence.ABSENT] == absent
        assert counts[subject.FactoryFieldPresence.ACTIVE_AND_COMMENTED] == 0

    profile_by_path = {profile.inner_path: profile for profile in profiles}
    kf1978 = tuple(
        profile
        for profile in profiles
        if profile.option_values("chip_id", section_type="btminer") == ("0x1978",)
    )
    assert len(kf1978) == 47
    assert tuple(
        profile.inner_path
        for profile in kf1978
        if subject.inspect_factory_profile(
            held_miner_profiles,
            profile,
            exact_inner_path=profile.inner_path,
        ).has_factory_section
    ) == (
        "etc/config/btminer.default.common",
        "etc/config/btminer.default.m50s++.vk10",
        "etc/config/btminer.default.m50s++.vk30",
        "etc/config/btminer.default.m50s+.vk10",
        "etc/config/btminer.default.m50s+.vk20",
        "etc/config/btminer.default.m50s+.vk30",
        "etc/config/btminer.default.m50s.vk10",
        "etc/config/btminer.default.m50s.vk30",
    )

    m50 = profile_by_path["etc/config/btminer.default.m50s++.vk10"]
    assert (m50.receipt.member_size, m50.receipt.member_sha256) == (
        593,
        "9b0f7fa3465a6ed1d423d86344942e7434c328ec470897ca7d0ee82c015e31dc",
    )
    m50_factory = subject.inspect_factory_profile(
        held_miner_profiles,
        m50,
        exact_inner_path=m50.inner_path,
    )
    assert m50_factory.source_miner_type_observation == "M50S++VK10"
    assert m50_factory.field("cool_temp").active_options[0].value == "38"
    assert m50_factory.field("freq_target").commented_options[0].value == "300"
    assert m50_factory.field("freq_target").commented_options[0].raw_line == (
        "\t#option freq_target       '300'"
    )

    m56 = profile_by_path["etc/config/btminer.default.m56s++.vk10"]
    assert (m56.receipt.member_size, m56.receipt.member_sha256) == (
        499,
        "ba5f11086afbe6b1d06ad1f7a729d1768ae89c28704119a028261400cd0d105e",
    )
    m56_factory = subject.inspect_factory_profile(
        held_miner_profiles,
        m56,
        exact_inner_path=m56.inner_path,
    )
    assert m56_factory.source_miner_type_observation == "M56S++VK10"
    assert m56_factory.has_factory_section is False
    assert m56_factory.field("cool_temp").presence is subject.FactoryFieldPresence.ABSENT
