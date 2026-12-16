# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Evidence-only tests for the ePIC powerplay SWUpdate A/B rail decoder.

Real held packages (the v1.24.0 .swu in the main checkout's git-ignored
knowledge-base firmware archive; the v1.28.4 assets in the 2026-11-05
session acquisition directory) pin the frozen A/B mechanics byte-exactly.
Every other law is pinned with self-authored structural vectors so the
suite stays meaningful on a clean checkout where the vendor bytes are
absent (skip-with-reason, never silent).
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import socket
import subprocess
from typing import Any, Optional

import pytest

from dcent_toolbox.core.epic_powerplay_swu_package import (
    FROZEN_AB_MECHANICS_SHA256,
    POWERPLAY_MEMBER_ORDER,
    POWERPLAY_V1240_ANTMINER,
    POWERPLAY_V1284_ANTMINER,
    POWERPLAY_V1284_DUAL,
    POWERPLAY_V1284_LEGACY_S19,
    POWERPLAY_V1284_SDRECOVERY,
    PowerplaySwuError,
    _read_pinned_source,
    analyze_powerplay_sdrecovery,
    analyze_powerplay_swu,
    held_powerplay_zip,
    join_powerplay_members,
    parse_powerplay_sw_description,
    parse_swupdate_container,
    plan_swupdate_apply,
    read_held_swu_bytes,
)

REPO_ROOT = Path(__file__).resolve().parents[3]

UPDATE_PROFILES = (
    POWERPLAY_V1240_ANTMINER,
    POWERPLAY_V1284_ANTMINER,
    POWERPLAY_V1284_LEGACY_S19,
    POWERPLAY_V1284_DUAL,
)


def _held_or_skip(profile: Any) -> Path:
    source = held_powerplay_zip(profile, repo_root=REPO_ROOT)
    if source is None:
        pytest.skip(f"held powerplay asset absent from this checkout: {profile.zip_name}")
    return source


# ---------------------------------------------------------------------------
# Self-authored structural vectors (never vendor bytes)
# ---------------------------------------------------------------------------

_LAW_SCRIPT = """function select_device(img)
    local out = execute_command('mountpoint -n /')
    local blk, partition = out:match('/dev/mmcblk(%d+)p(%d+)')
    if partition == '2' then
        partition = '3'
    elseif partition == '3' then
        partition = '2'
    else
        return false, nil
    end
    if blk and partition then
        local dev = img.device
        local sub = dev:gsub(':blknum:', blk)
        local fin = sub:gsub(':partnum:', partition)
        img.device = fin
    else
        return false, nil
    end
    return true, img
end
"""


def _manifest(
    *,
    script: str = _LAW_SCRIPT,
    version: str = "0.1.0",
    reboot: Any = False,
    images: Optional[list[dict[str, Any]]] = None,
    scripts: Optional[list[dict[str, Any]]] = None,
    software_extra: Optional[dict[str, Any]] = None,
    top_extra: Optional[dict[str, Any]] = None,
) -> bytes:
    software: dict[str, Any] = {
        "embedded-script": script,
        "version": version,
        "reboot": reboot,
        "images": images
        if images is not None
        else [
            {
                "filename": "tf-a.stm32",
                "hook": "select_device",
                "device": "/dev/mmcblk:blknum:boot0",
            },
            {
                "filename": "tf-a.stm32",
                "hook": "select_device",
                "device": "/dev/mmcblk:blknum:boot1",
            },
            {
                "filename": "fip.bin",
                "hook": "select_device",
                "device": "/dev/mmcblk:blknum:p1",
            },
            {
                "filename": "rootfs.ext2.gz",
                "compressed": "zlib",
                "hook": "select_device",
                "device": "/dev/mmcblk:blknum:p:partnum:",
            },
        ],
        "scripts": scripts
        if scripts is not None
        else [
            {"filename": "emmc_pre_install_script.sh", "type": "preinstall"},
            {"filename": "emmc_post_install_script.sh", "type": "postinstall"},
        ],
    }
    if software_extra is not None:
        software.update(software_extra)
    document = {"software": software}
    if top_extra is not None:
        document.update(top_extra)
    # Dialect-faithful: SWUpdate emits literal newlines inside the
    # embedded-script string (json-c), not \n escapes.
    return json.dumps(document, indent=2).replace("\\n", "\n").encode("utf-8")


def _cpio_member(
    name: str,
    payload: bytes,
    *,
    magic: bytes = b"070702",
    mode: int = 0o100644,
    inode: int = 1000,
    declared_size: Optional[int] = None,
) -> bytes:
    namesize = len(name) + 1
    size = len(payload) if declared_size is None else declared_size
    checksum = (sum(payload) & 0xFFFFFFFF) if magic == b"070702" else 0
    fields = (
        inode,
        mode,
        1000,
        1000,
        1,
        1_785_886_495,
        size,
        252,
        1,
        0,
        0,
        namesize,
        checksum,
    )
    header = magic + "".join(f"{value:08X}" for value in fields).encode("ascii")
    record = header + name.encode("ascii") + b"\0"
    record += b"\0" * (-len(record) % 4)
    record += payload[:size] if declared_size is not None else payload
    record += b"\0" * (-len(record) % 4)
    return record


def _cpio(
    members: list[tuple[str, bytes]],
    *,
    trailer: bool = True,
    tail_zeros: int = 0,
    magic: bytes = b"070702",
) -> bytes:
    body = b"".join(
        _cpio_member(name, payload, magic=magic) for name, payload in members
    )
    if trailer:
        body += _cpio_member("TRAILER!!!", b"", mode=0, inode=0, magic=magic)
    # Held law: zero-pad to the next 512-byte boundary (tail_zeros
    # overrides for tamper vectors).
    if tail_zeros:
        body += b"\0" * tail_zeros
    else:
        body += b"\0" * (-len(body) % 512)
    return body


def _synthetic_payloads() -> dict[str, bytes]:
    return {
        "sw-description": _manifest(),
        "rootfs.ext2.gz": b"fake-rootfs-zlib" * 8,
        "fip.bin": b"fake-fip" * 7,
        "tf-a.stm32": b"fake-tf-a" * 5,
        "emmc_post_install_script.sh": b"#!/bin/sh\n# post\n",
        "emmc_pre_install_script.sh": b"#!/bin/sh\n# pre\n",
    }


def _synthetic_container(
    payloads: Optional[dict[str, bytes]] = None,
) -> Any:
    payloads = payloads if payloads is not None else _synthetic_payloads()
    members = [(name, payloads[name]) for name in POWERPLAY_MEMBER_ORDER]
    return parse_swupdate_container(_cpio(members))


def _plain_cpio(payloads: Optional[dict[str, bytes]] = None, **kwargs: Any) -> bytes:
    payloads = payloads if payloads is not None else _synthetic_payloads()
    members = [(name, payloads[name]) for name in POWERPLAY_MEMBER_ORDER]
    return _cpio(members, **kwargs)


def _pad512(data: bytes) -> bytes:
    """Zero-pad one raw cpio record stack to the held 512-byte law."""

    return data + b"\0" * (-len(data) % 512)


# ---------------------------------------------------------------------------
# Real held fixtures: the frozen A/B mechanics
# ---------------------------------------------------------------------------


def test_v1240_held_package_pins_the_contract() -> None:
    _held_or_skip(POWERPLAY_V1240_ANTMINER)
    analysis = analyze_powerplay_swu(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)

    assert analysis.rail == "antminer"
    assert analysis.release == "v1.24.0"
    assert analysis.source_sha256 == (
        "833784cf9d00a905264798a6293665ab394a9fa4f3577be9bbb309080d5acab4"
    )
    assert analysis.swu_sha256 == (
        "c209a02a8fac7d75bbf2374e9143f1f97f95147ef4a9bbfd16a4b88ea6252b73"
    )
    assert analysis.cpio_format == "070702 CRC-newc"
    assert analysis.member_names == POWERPLAY_MEMBER_ORDER + ("TRAILER!!!",)
    assert analysis.tail_zero_bytes == 152
    # The manifest pins nothing: the load-bearing honesty fact.
    assert analysis.version == "0.1.0"
    assert analysis.sha256_pin_count == 0
    assert analysis.ivt_pin_count == 0
    assert analysis.signed_sw_description_present is False
    assert analysis.reboot_commanded is False
    assert analysis.manifest_version_tracks_release is False
    # The slot-inversion law, decoded from the Lua.
    assert analysis.inversion.booted_partition_a == "2"
    assert analysis.inversion.booted_partition_b == "3"
    assert analysis.inversion.written_partition_when_booted_a == "3"
    assert analysis.inversion.written_partition_when_booted_b == "2"
    # The A/B mechanics triple is the frozen set.
    assert analysis.frozen_mechanics_confirmed is True
    assert analysis.frozen_mechanics_member_sha256 == FROZEN_AB_MECHANICS_SHA256
    # Every authority boolean is denied.
    assert analysis.authorizes_execution is False
    assert analysis.device_write_authorized is False
    assert analysis.recovery_execution_authorized is False
    assert analysis.install_authorized is False
    assert analysis.device_contact == "none"
    assert analysis.network_contact == "none"


@pytest.mark.parametrize("profile", UPDATE_PROFILES[1:], ids=lambda p: p.rail)
def test_v1284_held_variants_reuse_the_frozen_mechanics(profile: Any) -> None:
    _held_or_skip(profile)
    analysis = analyze_powerplay_swu(profile, repo_root=REPO_ROOT)

    assert analysis.release == "v1.28.4"
    assert analysis.version == "0.1.0"
    assert analysis.member_names == POWERPLAY_MEMBER_ORDER + ("TRAILER!!!",)
    assert analysis.frozen_mechanics_confirmed is True
    assert analysis.sha256_pin_count == 0
    assert analysis.ivt_pin_count == 0
    assert analysis.signed_sw_description_present is False
    assert analysis.reboot_commanded is False
    assert (analysis.inversion.booted_partition_a, analysis.inversion.booted_partition_b) == (
        "2",
        "3",
    )
    assert analysis.authorizes_execution is False


def test_frozen_ab_mechanics_are_byte_identical_across_all_held_versions() -> None:
    """The core pin: sw-description + both emmc scripts never changed.

    v1.24.0 (2026-08-05) through all three v1.28.4 variants carry the
    same A/B mechanics bytes; only tf-a/fip/rootfs payloads move.  This
    is the acquisition report §5 frozen-geometry claim, re-proven from
    the held bytes.
    """

    parsed: list[dict[str, str]] = []
    for profile in UPDATE_PROFILES:
        if held_powerplay_zip(profile, repo_root=REPO_ROOT) is None:
            pytest.skip(
                f"held powerplay asset absent from this checkout: {profile.zip_name}"
            )
        parsed.append(
            analyze_powerplay_swu(profile, repo_root=REPO_ROOT).member_sha256
        )

    for member, pinned in FROZEN_AB_MECHANICS_SHA256.items():
        assert {digests[member] for digests in parsed} == {pinned}, member


def test_payload_deltas_differ_per_variant() -> None:
    held = [
        profile
        for profile in UPDATE_PROFILES
        if held_powerplay_zip(profile, repo_root=REPO_ROOT) is not None
    ]
    if len(held) < 2:
        pytest.skip("fewer than two held powerplay updates in this checkout")
    digests = [
        analyze_powerplay_swu(profile, repo_root=REPO_ROOT).member_sha256
        for profile in held
    ]
    for member in ("tf-a.stm32", "fip.bin", "rootfs.ext2.gz"):
        assert len({d[member] for d in digests}) == len(digests), member


def test_held_manifest_is_not_strict_rfc_json() -> None:
    """SWUpdate emits the embedded Lua with literal newlines (json-c dialect)."""

    if held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT) is None:
        pytest.skip("held v1.24.0 powerplay update absent from this checkout")
    container = parse_swupdate_container(
        read_held_swu_bytes(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)
    )
    raw = container.payload("sw-description")
    with pytest.raises(json.JSONDecodeError):
        json.loads(raw.decode("utf-8"))
    assert parse_powerplay_sw_description(raw).version == "0.1.0"


def test_held_swu_bytes_round_trip_through_the_container_parser() -> None:
    if held_powerplay_zip(POWERPLAY_V1284_ANTMINER, repo_root=REPO_ROOT) is None:
        pytest.skip("held v1.28.4 powerplay update absent from this checkout")
    swu = read_held_swu_bytes(POWERPLAY_V1284_ANTMINER, repo_root=REPO_ROOT)
    assert hashlib.sha256(swu).hexdigest() == POWERPLAY_V1284_ANTMINER.zip_member.sha256
    container = parse_swupdate_container(swu)
    assert container.total_bytes == len(swu)
    assert container.member_names == POWERPLAY_MEMBER_ORDER + ("TRAILER!!!",)
    # Held geometry: sw-description body at 0x80, same header layout as v1.24.0.
    assert container.members[0].data_offset == 0x80
    assert container.members[0].size_bytes == 1576


def test_held_sdrecovery_gpt_materializes_the_ab_slot_inventory() -> None:
    if held_powerplay_zip(POWERPLAY_V1284_SDRECOVERY, repo_root=REPO_ROOT) is None:
        pytest.skip("held v1.28.4 powerplay sdrecovery absent from this checkout")
    layout = analyze_powerplay_sdrecovery(repo_root=REPO_ROOT)

    assert [(p.name, p.size_bytes) for p in layout.partitions] == [
        ("fsbl1", 512 * 1024),
        ("fsbl2", 512 * 1024),
        ("fip", 2 * 1024 * 1024),
        ("rootfs", 256 * 1024 * 1024),
        ("rootfs2", 256 * 1024 * 1024),
    ]
    assert [p.first_lba for p in layout.partitions] == [34, 1058, 2082, 6178, 530466]
    # Exactly one A/B rootfs carries the legacy-bootable attribute: the
    # GPT flip the post-install script performs on the update rail.
    assert layout.bootable_partition == "rootfs"
    assert layout.partitions[3].attributes == 0x4
    assert layout.partitions[4].attributes == 0x0
    assert layout.matches_frozen_ab_rail is True


def test_cross_version_asset_aliasing_is_refused(tmp_path: Path) -> None:
    """A v1.28.4 zip renamed as the v1.24.0 source must not be admitted."""

    v1240 = held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)
    v1284 = held_powerplay_zip(POWERPLAY_V1284_ANTMINER, repo_root=REPO_ROOT)
    if v1240 is None or v1284 is None:
        pytest.skip("both v1.24.0 and v1.28.4 powerplay updates must be held")
    aliased = tmp_path / POWERPLAY_V1240_ANTMINER.zip_name
    aliased.write_bytes(v1284.read_bytes())

    with pytest.raises(PowerplaySwuError, match="refusal: source-(size|sha256)"):
        _read_pinned_source(
            aliased,
            POWERPLAY_V1240_ANTMINER.zip_name,
            POWERPLAY_V1240_ANTMINER.zip_size_bytes,
            POWERPLAY_V1240_ANTMINER.zip_sha256,
            keep_bytes=True,
        )


def test_held_dir_override_is_exclusive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)
    if source is None:
        pytest.skip("held v1.24.0 powerplay update absent from this checkout")
    override = tmp_path / "held"
    (override / "research/firmware-archive/epic-umcos/v1.24.0").mkdir(parents=True)
    monkeypatch.setenv("DCENT_EPIC_POWERPLAY_HELD_DIR", str(override))

    assert held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT) is None
    override_copy = (
        override / "research/firmware-archive/epic-umcos/v1.24.0"
        / POWERPLAY_V1240_ANTMINER.zip_name
    )
    override_copy.write_bytes(source.read_bytes())
    found = held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)
    assert found == override_copy


# ---------------------------------------------------------------------------
# Structural container law (always runs, self-authored vectors)
# ---------------------------------------------------------------------------


def test_synthetic_container_round_trip() -> None:
    container = _synthetic_container()

    assert container.magic == "070702"
    assert container.member_names == POWERPLAY_MEMBER_ORDER + ("TRAILER!!!",)
    assert container.total_bytes % 512 == 0
    first = container.members[0]
    assert first.name == "sw-description"
    assert first.header_offset == 0
    assert first.data_offset == 0x80
    assert first.sha256 == hashlib.sha256(container.payload("sw-description")).hexdigest()
    for member in container.members[:-1]:
        assert member.mode == 0o100644
    assert container.member("absent") is None
    assert container.member("TRAILER!!!") is not None


def test_newc_magic_without_checksum_is_admitted() -> None:
    payloads = _synthetic_payloads()
    data = _plain_cpio(payloads, magic=b"070701")
    container = parse_swupdate_container(data)
    assert container.magic == "070701"
    assert container.member_names == POWERPLAY_MEMBER_ORDER + ("TRAILER!!!",)


def test_wrong_magic_is_refused() -> None:
    data = bytearray(_plain_cpio())
    data[0:6] = b"070707"
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-magic"):
        parse_swupdate_container(bytes(data))


def test_truncated_cpio_is_refused() -> None:
    data = _plain_cpio(tail_zeros=8)
    # Half-cut: breaks 512 alignment first.
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-tail"):
        parse_swupdate_container(data[: len(data) // 2])
    # Aligned cut inside a later member.
    cut = (len(data) // 2 // 512) * 512 or 512
    with pytest.raises(PowerplaySwuError):
        parse_swupdate_container(data[:cut])


def test_member_size_overrun_is_refused() -> None:
    inflated = _cpio_member("sw-description", _manifest(), declared_size=1 << 20)
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-payload-oob"):
        parse_swupdate_container(_pad512(inflated))


def test_nonzero_name_padding_is_refused() -> None:
    data = bytearray(_plain_cpio())
    # sw-description header is 110 bytes + 14-char name + NUL = 125.
    data[125] = 1
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-name-padding"):
        parse_swupdate_container(bytes(data))


def test_bad_checksum_is_refused() -> None:
    payloads = _synthetic_payloads()
    member = bytearray(
        _cpio_member("sw-description", payloads["sw-description"])
    )
    member[0x80] ^= 1  # flip one payload byte; header checksum now stale
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-checksum"):
        parse_swupdate_container(_pad512(bytes(member)))


def test_missing_trailer_is_refused() -> None:
    payloads = _synthetic_payloads()
    no_trailer = _plain_cpio(payloads, trailer=False)
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-(magic|header-truncated)"):
        parse_swupdate_container(no_trailer)

    # Member ceiling: sw-description + 15 more members, never a trailer.
    members = [("sw-description", payloads["sw-description"])]
    members += [(f"filler-{index:02d}.bin", b"x") for index in range(15)]
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-trailer-missing"):
        parse_swupdate_container(_cpio(members))


def test_nonzero_tail_and_non512_alignment_are_refused() -> None:
    dirty_tail = bytearray(_plain_cpio(tail_zeros=32))
    dirty_tail[-1] = 1
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-tail"):
        parse_swupdate_container(bytes(dirty_tail))
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-tail"):
        parse_swupdate_container(_plain_cpio(tail_zeros=3))


def test_member_mode_traversal_and_duplicates_are_refused() -> None:
    executable = _cpio_member("sw-description", _manifest(), mode=0o100755)
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-member-mode"):
        parse_swupdate_container(_pad512(executable))

    traversal = _cpio_member("../evil", b"x")
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-member-name"):
        parse_swupdate_container(_pad512(traversal))

    duplicate = _cpio_member("sw-description", b"x") + _cpio_member(
        "sw-description", b"y"
    )
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-member-name"):
        parse_swupdate_container(_pad512(duplicate))


def test_first_member_must_be_sw_description() -> None:
    payloads = _synthetic_payloads()
    order = list(POWERPLAY_MEMBER_ORDER)
    order[0], order[1] = order[1], order[0]
    members = [(name, payloads[name]) for name in order]
    with pytest.raises(PowerplaySwuError, match="refusal: cpio-first-member"):
        parse_swupdate_container(_cpio(members))


# ---------------------------------------------------------------------------
# sw-description contract law (always runs)
# ---------------------------------------------------------------------------


def test_synthetic_manifest_decodes_the_contract() -> None:
    description = parse_powerplay_sw_description(_manifest())

    assert description.version == "0.1.0"
    assert description.reboot is False
    assert description.sha256_pin_count == 0
    assert description.ivt_pin_count == 0
    assert description.inversion.booted_partition_a == "2"
    assert description.inversion.booted_partition_b == "3"
    assert description.inversion.written_partition_when_booted_a == "3"
    assert description.inversion.written_partition_when_booted_b == "2"
    assert [
        (i.filename, i.device_template, i.compressed) for i in description.images
    ] == [
        ("tf-a.stm32", "/dev/mmcblk:blknum:boot0", None),
        ("tf-a.stm32", "/dev/mmcblk:blknum:boot1", None),
        ("fip.bin", "/dev/mmcblk:blknum:p1", None),
        ("rootfs.ext2.gz", "/dev/mmcblk:blknum:p:partnum:", "zlib"),
    ]
    assert [(s.filename, s.script_type) for s in description.scripts] == [
        ("emmc_pre_install_script.sh", "preinstall"),
        ("emmc_post_install_script.sh", "postinstall"),
    ]
    assert description.referenced_filenames == (
        "tf-a.stm32",
        "fip.bin",
        "rootfs.ext2.gz",
        "emmc_pre_install_script.sh",
        "emmc_post_install_script.sh",
    )


@pytest.mark.parametrize(
    "kwargs,refusal",
    [
        (dict(script="function other(img) end"), "unknown-slot-inversion-script"),
        (
            dict(
                script=_LAW_SCRIPT.replace(
                    "if partition == '2' then\n        partition = '3'",
                    "if partition == '2' then\n        partition = '4'",
                )
            ),
            "unknown-slot-inversion-script",
        ),
        (dict(version="9.9.9"), "sw-description-version"),
        (dict(reboot="no"), "sw-description-reboot-type"),
        (dict(top_extra={"extra": 1}), "sw-description-top-level"),
        (
            dict(software_extra={"hardware-compatibility": ["x-r1"]}),
            "product-scoped-sw-description-not-powerplay-shape",
        ),
        (dict(software_extra={"unknown-key": 1}), "unknown-sw-description-key"),
        (dict(software_extra={"images": None}), "sw-description-shape"),
        (
            dict(
                images=[
                    {
                        "filename": "fip.bin",
                        "hook": "select_device",
                        "device": "/dev/mmcblk0p1",
                    }
                ]
            ),
            "unknown-device-template",
        ),
        (
            dict(
                images=[{"filename": "fip.bin", "device": "/dev/mmcblk:blknum:p1"}]
            ),
            "unknown-image-hook",
        ),
        (
            dict(
                images=[
                    {
                        "filename": "fip.bin",
                        "hook": "reboot_now",
                        "device": "/dev/mmcblk:blknum:p1",
                    }
                ]
            ),
            "unknown-image-hook",
        ),
        (
            dict(
                images=[
                    {
                        "filename": "rootfs.ext2.gz",
                        "hook": "select_device",
                        "device": "/dev/mmcblk:blknum:p:partnum:",
                        "compressed": "gzip",
                    }
                ]
            ),
            "unknown-compression",
        ),
        (
            dict(
                images=[
                    {
                        "filename": "fip.bin",
                        "hook": "select_device",
                        "device": "/dev/mmcblk:blknum:p1",
                        "unexpected": True,
                    }
                ]
            ),
            "unknown-image-field",
        ),
        (dict(scripts=[{"filename": "x.sh", "type": "postcommit"}]), "unknown-script-type"),
    ],
)
def test_unknown_manifest_shapes_fail_closed(kwargs: dict, refusal: str) -> None:
    with pytest.raises(PowerplaySwuError, match=f"refusal: {refusal}"):
        parse_powerplay_sw_description(_manifest(**kwargs))


# ---------------------------------------------------------------------------
# ADV-S20-06: the inversion branch must be BOUND to the ':partnum:' gsub
# ---------------------------------------------------------------------------


def test_swapped_partnum_gsub_target_is_refused() -> None:
    """The named tamper: same branch, gsub consumes a different variable.

    The branch claims 2<->3 while the script substitutes the mmcblk device
    number into the partition placeholder -- the device would write a
    different slot than the decoded law describes.  Refuse, don't decode.
    """

    swapped = _LAW_SCRIPT.replace(
        "sub:gsub(':partnum:', partition)", "sub:gsub(':partnum:', blk)"
    )
    assert swapped != _LAW_SCRIPT
    with pytest.raises(
        PowerplaySwuError, match="refusal: slot-inversion-gsub-unbound"
    ):
        parse_powerplay_sw_description(_manifest(script=swapped))


def test_hardcoded_partnum_gsub_literal_is_refused() -> None:
    """A hardcoded write target: the gsub substitutes a quoted literal, so
    the branch's inversion never reaches the device template."""

    hardcoded = _LAW_SCRIPT.replace(
        "sub:gsub(':partnum:', partition)", "sub:gsub(':partnum:', '2')"
    )
    assert hardcoded != _LAW_SCRIPT
    with pytest.raises(
        PowerplaySwuError, match="refusal: slot-inversion-gsub-unbound"
    ):
        parse_powerplay_sw_description(_manifest(script=hardcoded))


def test_stray_second_partnum_gsub_is_refused() -> None:
    """A decoy verified gsub plus one stray substitution: EVERY occurrence
    of the placeholder substitution is checked, not just the first."""

    decoy = _LAW_SCRIPT.replace(
        "return true, img",
        "local shadow = sub:gsub(':partnum:', evil)\n    return true, img",
    )
    assert decoy != _LAW_SCRIPT
    with pytest.raises(
        PowerplaySwuError, match="refusal: slot-inversion-gsub-unbound"
    ):
        parse_powerplay_sw_description(_manifest(script=decoy))


def test_branch_variable_detached_from_probe_capture_is_refused() -> None:
    """The branch may mutate a local that was never fed by the boot probe's
    partition capture -- an inverted value with no provenance."""

    detached = _LAW_SCRIPT.replace(
        "local blk, partition = out:match", "local blk, part = out:match"
    )
    assert detached != _LAW_SCRIPT
    with pytest.raises(
        PowerplaySwuError, match="refusal: slot-inversion-gsub-unbound"
    ):
        parse_powerplay_sw_description(_manifest(script=detached))


def test_unbound_probe_match_is_refused() -> None:
    """A match() whose captures are never bound to locals cannot be
    verified against anything -- refuse at the capture, not the gsub."""

    unbound = _LAW_SCRIPT.replace(
        "local blk, partition = out:match('/dev/mmcblk(%d+)p(%d+)')",
        "local _ = out:match('/dev/mmcblk(%d+)p(%d+)')",
    )
    assert unbound != _LAW_SCRIPT
    with pytest.raises(
        PowerplaySwuError, match="refusal: slot-inversion-capture-unbound"
    ):
        parse_powerplay_sw_description(_manifest(script=unbound))


def test_consistent_variable_renames_still_decode_and_record_the_pair() -> None:
    """The decode stays agnostic about cosmetic names: rename every local
    CONSISTENTLY and the same law decodes, with the verified pair recorded
    on the law itself."""

    renamed = (
        _LAW_SCRIPT.replace("partition", "slot")
        .replace("local blk,", "local devno,")
        .replace("if blk and slot then", "if devno and slot then")
        .replace("dev:gsub(':blknum:', blk)", "dev:gsub(':blknum:', devno)")
    )
    assert renamed != _LAW_SCRIPT
    description = parse_powerplay_sw_description(_manifest(script=renamed))

    assert description.inversion.booted_partition_a == "2"
    assert description.inversion.written_partition_when_booted_a == "3"
    assert description.inversion.inversion_variable == "slot"
    assert description.inversion.partnum_gsub_argument == "slot"
    assert description.inversion.gsub_binding_verified is True


def test_libconfig_form_is_refused() -> None:
    with pytest.raises(PowerplaySwuError, match="refusal: sw-description-json"):
        parse_powerplay_sw_description(b'software = { version = "0.1.0"; };')


def test_missing_manifest_keys_are_refused() -> None:
    document = json.loads(json.dumps({"software": {"version": "0.1.0"}}))
    with pytest.raises(PowerplaySwuError, match="refusal: sw-description-shape"):
        parse_powerplay_sw_description(json.dumps(document).encode())


def test_two_inverted_images_are_refused() -> None:
    images = [
        {
            "filename": "rootfs-a.ext2.gz",
            "hook": "select_device",
            "device": "/dev/mmcblk:blknum:p:partnum:",
        },
        {
            "filename": "rootfs-b.ext2.gz",
            "hook": "select_device",
            "device": "/dev/mmcblk:blknum:p:partnum:",
        },
    ]
    with pytest.raises(PowerplaySwuError, match="refusal: sw-description-shape"):
        parse_powerplay_sw_description(_manifest(images=images))


def test_manifest_sha_pin_mismatch_is_refused() -> None:
    """The 'wrong sha member' tamper: a declared pin that the bytes break."""

    payloads = _synthetic_payloads()
    description = parse_powerplay_sw_description(
        _manifest(
            images=[
                {
                    "filename": "tf-a.stm32",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:boot0",
                },
                {
                    "filename": "tf-a.stm32",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:boot1",
                },
                {
                    "filename": "fip.bin",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:p1",
                    "sha256": "0" * 64,
                },
                {
                    "filename": "rootfs.ext2.gz",
                    "compressed": "zlib",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:p:partnum:",
                },
            ]
        )
    )
    container = _synthetic_container(payloads)
    with pytest.raises(PowerplaySwuError, match="refusal: manifest-sha256-mismatch"):
        join_powerplay_members(description, container)


def test_matching_manifest_sha_pin_is_admitted_and_counted() -> None:
    payloads = _synthetic_payloads()
    fip_sha = hashlib.sha256(payloads["fip.bin"]).hexdigest()
    description = parse_powerplay_sw_description(
        _manifest(
            images=[
                {
                    "filename": "tf-a.stm32",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:boot0",
                },
                {
                    "filename": "tf-a.stm32",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:boot1",
                },
                {
                    "filename": "fip.bin",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:p1",
                    "sha256": fip_sha,
                },
                {
                    "filename": "rootfs.ext2.gz",
                    "compressed": "zlib",
                    "hook": "select_device",
                    "device": "/dev/mmcblk:blknum:p:partnum:",
                },
            ]
        )
    )
    join_powerplay_members(description, _synthetic_container(payloads))
    assert description.sha256_pin_count == 1


def test_member_inventory_join_refusals() -> None:
    payloads = _synthetic_payloads()
    description = parse_powerplay_sw_description(payloads["sw-description"])

    missing = dict(payloads)
    del missing["fip.bin"]
    members = [(name, missing[name]) for name in POWERPLAY_MEMBER_ORDER if name in missing]
    with pytest.raises(PowerplaySwuError, match="refusal: member-inventory"):
        join_powerplay_members(
            description, parse_swupdate_container(_cpio(members))
        )

    extra = dict(payloads)
    extra["rogue-member.bin"] = b"x"
    members = [(name, extra[name]) for name in POWERPLAY_MEMBER_ORDER] + [
        ("rogue-member.bin", b"x")
    ]
    with pytest.raises(PowerplaySwuError, match="refusal: member-inventory"):
        join_powerplay_members(
            description, parse_swupdate_container(_cpio(members))
        )


# ---------------------------------------------------------------------------
# The planner law (always runs)
# ---------------------------------------------------------------------------


def _synthetic_plan() -> Any:
    return plan_swupdate_apply(parse_powerplay_sw_description(_manifest()))


def test_plan_orders_writes_and_scripts_per_the_contract() -> None:
    plan = _synthetic_plan()

    assert [(w.order, w.filename, w.target_slot) for w in plan.writes] == [
        (0, "tf-a.stm32", "boot0"),
        (1, "tf-a.stm32", "boot1"),
        (2, "fip.bin", "p1"),
        (3, "rootfs.ext2.gz", "p2-or-p3"),
    ]
    assert plan.writes[3].compressed == "zlib"
    assert plan.writes[0].compressed is None
    assert plan.preinstall_scripts == ("emmc_pre_install_script.sh",)
    assert plan.postinstall_scripts == ("emmc_post_install_script.sh",)
    assert plan.contract_version == "0.1.0"
    assert plan.reboot_commanded is False
    assert plan.integrity_posture == "no-in-manifest-verification"


def test_plan_slot_inversion_law() -> None:
    plan = _synthetic_plan()

    assert plan.slot_assignment("2") == (
        ("tf-a.stm32", "boot0"),
        ("tf-a.stm32", "boot1"),
        ("fip.bin", "p1"),
        ("rootfs.ext2.gz", "p3"),
    )
    assert plan.slot_assignment("3")[-1] == ("rootfs.ext2.gz", "p2")
    for booted in ("1", "4", "", "mmcblk0p2"):
        with pytest.raises(
            PowerplaySwuError,
            match="refusal: slot-inversion-requires-rootfs-a-or-b-slot",
        ):
            plan.slot_assignment(booted)


def test_plan_slot_assignment_derives_from_the_verified_pair() -> None:
    """ADV-S20-06: the plan's slot assignment rides the SAME law object the
    decode verified -- the recorded branch/gsub pair, not an independent
    reading of the script."""

    plan = _synthetic_plan()

    assert plan.slot_inversion.gsub_binding_verified is True
    assert plan.slot_inversion.inversion_variable == "partition"
    assert plan.slot_inversion.partnum_gsub_argument == "partition"
    # The assignment IS the verified pair's law: booted p2 -> write p3.
    assert plan.slot_assignment("2")[-1] == ("rootfs.ext2.gz", "p3")
    assert plan.slot_assignment("3")[-1] == ("rootfs.ext2.gz", "p2")


def test_plan_requires_the_verified_slot_binding() -> None:
    """ADV-S20-06: an inversion law read independently of the embedded
    script (hand-built, or mutated after parse) can claim any inversion;
    the planner refuses it instead of planning writes against it."""

    description = parse_powerplay_sw_description(_manifest())
    unverified = replace(
        description,
        inversion=replace(
            description.inversion,
            inversion_variable="",
            partnum_gsub_argument="",
        ),
    )
    with pytest.raises(
        PowerplaySwuError, match="refusal: plan-requires-verified-slot-binding"
    ):
        plan_swupdate_apply(unverified)
    # The law object still inverts on its own; only the planner weld refuses.
    assert unverified.inversion.invert("2") == "3"
    assert unverified.inversion.gsub_binding_verified is False


def test_plan_refuses_execution_and_device_paths_by_construction() -> None:
    plan = _synthetic_plan()

    assert plan.authorizes_execution is False
    assert plan.device_write_authorized is False
    with pytest.raises((TypeError, ValueError)):  # init=False since py3.9
        replace(plan, authorizes_execution=True)
    for call in (lambda: plan.resolve_device_paths(),
                 lambda: plan.resolve_device_paths(mmc_device="/dev/mmcblk0")):
        with pytest.raises(
            PowerplaySwuError,
            match="refusal: device-path-resolution-refused-planner-is-analysis-only",
        ):
            call()


def test_plan_json_carries_the_authority_refusals() -> None:
    document = json.loads(_synthetic_plan().to_json())

    assert document["authorizes_execution"] is False
    assert document["device_write_authorized"] is False
    assert document["device_path_resolution"] == "refused-planner-is-analysis-only"
    assert document["integrity_posture"] == "no-in-manifest-verification"
    assert document["slot_inversion"] == {
        "booted_a": "2",
        "booted_b": "3",
        "write_when_booted_a": "3",
        "write_when_booted_b": "2",
    }
    # Templates in the plan are always placeholder-guarded, never nodes.
    for write in document["writes"]:
        assert ":blknum:" in write["device_template"]


def test_plan_carries_our_hash_pins_when_a_container_is_supplied() -> None:
    payloads = _synthetic_payloads()
    description = parse_powerplay_sw_description(payloads["sw-description"])
    plan = plan_swupdate_apply(
        description, container=_synthetic_container(payloads)
    )

    assert plan.writes[0].member_sha256 == hashlib.sha256(
        payloads["tf-a.stm32"]
    ).hexdigest()
    assert plan.writes[2].member_sha256 == hashlib.sha256(
        payloads["fip.bin"]
    ).hexdigest()


def test_plan_accepts_analysis_and_refuses_foreign_objects() -> None:
    if held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT) is None:
        plan = plan_swupdate_apply(parse_powerplay_sw_description(_manifest()))
    else:
        plan = plan_swupdate_apply(
            analyze_powerplay_swu(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)
        )
        assert plan.slot_assignment("2")[-1] == ("rootfs.ext2.gz", "p3")
    assert plan.authorizes_execution is False
    with pytest.raises(
        PowerplaySwuError, match="refusal: plan-requires-powerplay-contract"
    ):
        plan_swupdate_apply(object())


# ---------------------------------------------------------------------------
# Host-only posture
# ---------------------------------------------------------------------------


def test_decoder_performs_no_external_action(monkeypatch: pytest.MonkeyPatch) -> None:
    def refused(*args: object, **kwargs: object) -> object:
        raise AssertionError("powerplay SWU decoder attempted external action")

    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(subprocess, "run", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)

    plan = plan_swupdate_apply(parse_powerplay_sw_description(_manifest()))
    assert plan.authorizes_execution is False

    if held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT) is not None:
        analysis = analyze_powerplay_swu(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT)
        assert analysis.device_contact == "none"
        assert analysis.network_contact == "none"


def test_absent_override_dir_disables_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DCENT_EPIC_POWERPLAY_HELD_DIR", str(tmp_path / "nowhere"))
    assert held_powerplay_zip(POWERPLAY_V1240_ANTMINER, repo_root=REPO_ROOT) is None


def test_wrong_basename_and_synthetic_source_are_refused(tmp_path: Path) -> None:
    source = tmp_path / POWERPLAY_V1240_ANTMINER.zip_name
    source.write_bytes(b"x")
    with pytest.raises(PowerplaySwuError, match="refusal: source-size"):
        _read_pinned_source(
            source,
            POWERPLAY_V1240_ANTMINER.zip_name,
            POWERPLAY_V1240_ANTMINER.zip_size_bytes,
            POWERPLAY_V1240_ANTMINER.zip_sha256,
            keep_bytes=False,
        )
    renamed = tmp_path / "renamed.zip"
    renamed.write_bytes(b"x")
    with pytest.raises(PowerplaySwuError, match="refusal: source-name"):
        _read_pinned_source(renamed, POWERPLAY_V1240_ANTMINER.zip_name, 1, "0" * 64,
                            keep_bytes=False)
