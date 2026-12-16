"""CV1835 overlay admission — verdict-class tests (wave 2, §5d + the
2026-11-05 reference registration)."""

from __future__ import annotations

import hashlib

from dcent_toolbox.core.cv1835_overlay_admission import (
    ADMISSION_PROBE,
    CV1835_STOCK_P3_FIRST_MEMBER_BYTES,
    CV1835_STOCK_P3_REFERENCES,
    MINERFS_SECTORS,
    STOCK_GPT_FIRST_LBAS,
    admission_probe_for,
    evaluate_cv1835_admission,
)

_REFERENCE = hashlib.sha256(b"stock-first-member").hexdigest()


def _admitting_observations() -> dict:
    return {
        "cpuinfo": 1,
        "kernel_release": "4.9.38-tag-",
        # Real stock builds carry the model string on line 2 (measured;
        # "Nov 15 2023"-shaped strings are line 1).
        "compile_time_line2": "Antminer S19k Pro",
        "gpt_first_lbas": dict(STOCK_GPT_FIRST_LBAS),
        "minerfs_sectors": MINERFS_SECTORS,
        "marker_head_counts": "4096 0",
        "p3_first_member_sha256": _REFERENCE,
        "incumbent_vnish": "absent",
        "incumbent_bos_ram": "absent",
        "efuse_shadow": "0" * 64,
    }


def test_clean_stock_unit_admits_with_reference():
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro",
        _admitting_observations(),
        stock_p3_references={"cv1835-s19kpro": _REFERENCE},
    )
    assert verdict.admitted
    assert verdict.reasons == ()


def test_kernel_drift_refuses():
    obs = _admitting_observations()
    obs["kernel_release"] = "5.15.0-something"
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("boot-law assumptions expire" in r for r in verdict.reasons)


def test_gpt_drift_refuses_named_partition():
    obs = _admitting_observations()
    obs["gpt_first_lbas"] = {**STOCK_GPT_FIRST_LBAS, "minerfs": 0xB000}
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("minerfs first LBA" in r for r in verdict.reasons)


def test_nonzero_marker_refuses():
    obs = _admitting_observations()
    obs["marker_head_counts"] = "4096 2"
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("marker p2" in r for r in verdict.reasons)


def test_unattributable_p3_refuses():
    obs = _admitting_observations()
    obs["p3_first_member_sha256"] = hashlib.sha256(b"someone-else").hexdigest()
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("not writable" in r for r in verdict.reasons)


def test_missing_reference_refuses_never_cross_model():
    # A genuinely unregistered rail (the reference-pending class): the
    # default registry no longer empties, so the override cannot express
    # "no reference" — use the real pending rail.
    verdict = evaluate_cv1835_admission(
        "cv1835-u3s19xph", _admitting_observations()
    )
    assert verdict.kind == "refused"
    assert any("never a cross-model reference" in r for r in verdict.reasons)


def test_vnish_incumbent_is_migration_not_refusal():
    obs = _admitting_observations()
    obs["incumbent_vnish"] = "present"
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "migrate_vnish_first"
    assert not verdict.admitted
    assert "remove_firmware" in verdict.reasons[0]


def test_bos_incumbent_refuses():
    obs = _admitting_observations()
    obs["incumbent_bos_ram"] = "present"
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert "boot0 hook" in verdict.reasons[0]


def test_nonzero_efuse_requires_classification():
    obs = _admitting_observations()
    obs["efuse_shadow"] = "0" * 60 + "1a2b"
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("6822c0fb1" in r for r in verdict.reasons)


def test_missing_probe_result_fails_closed():
    obs = _admitting_observations()
    del obs["marker_head_counts"]
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("fail-closed" in r for r in verdict.reasons)


def test_p3_window_size_law():
    obs = _admitting_observations()
    obs["minerfs_sectors"] = MINERFS_SECTORS + 1
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("minerfs p3" in r for r in verdict.reasons)


# --- The 2026-11-05 reference registration (CV-STOCK-P3-REFERENCES §5) ---


def test_six_rails_registered_with_consistent_l_table():
    assert set(CV1835_STOCK_P3_REFERENCES) == {
        "cv1835-s19jpro", "cv1835-s19kpro", "cv1835-s19xp",
        "cv1835-t21", "cv1835-u3s19xpplush", "cv1835-s21plus-hydro",
    }
    # A registered reference without its first-member length is an
    # incomplete registration; an L without a sha is dead data.
    assert set(CV1835_STOCK_P3_FIRST_MEMBER_BYTES) == set(CV1835_STOCK_P3_REFERENCES)
    for model, length in CV1835_STOCK_P3_FIRST_MEMBER_BYTES.items():
        assert isinstance(length, int) and 7_000_000 < length < 9_000_000, model


def test_registered_defaults_admit_end_to_end():
    obs = _admitting_observations()
    obs["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
    assert verdict.admitted
    assert verdict.reasons == ()


def test_registered_wrong_sha_refuses_and_era_alternates_do_not_sneak_in():
    obs = _admitting_observations()
    obs["p3_first_member_sha256"] = (
        # The s19kpro 2024-04-09 alternate-era sha from the report — a
        # pinned era admits only that era; the alternate must refuse.
        "303ed5ed492cc9f99a8cc25d925ea88275d171ee54611059a7ec790d5dcb3d6a"
    )
    verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
    assert verdict.kind == "refused"
    assert any("not writable" in r for r in verdict.reasons)


def test_compile_time_discriminator_refuses_wrong_model():
    obs = _admitting_observations()
    obs["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    verdict = evaluate_cv1835_admission("cv1835-t21", obs)
    assert verdict.kind == "refused"
    assert any("attributes cv1835-s19kpro, not cv1835-t21" in r for r in verdict.reasons)


def test_compile_time_discriminator_refuses_unregistered_string():
    obs = _admitting_observations()
    obs["compile_time_line2"] = "Antminer S21 Hyd"
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("not a registered model string" in r for r in verdict.reasons)


def test_compile_time_discriminator_fails_closed_on_empty():
    obs = _admitting_observations()
    obs["compile_time_line2"] = "  "
    verdict = evaluate_cv1835_admission(
        "cv1835-s19kpro", obs, stock_p3_references={"cv1835-s19kpro": _REFERENCE}
    )
    assert verdict.kind == "refused"
    assert any("fail-closed" in r for r in verdict.reasons)


def test_probe_resolves_first_member_end_for_registered_targets():
    resolved = admission_probe_for("cv1835-s19kpro")
    length = CV1835_STOCK_P3_FIRST_MEMBER_BYTES["cv1835-s19kpro"]
    p3_leg = dict(resolved)["p3_first_member_sha256"]
    assert f"head -c {length} /dev/mmcblk0p3" in p3_leg
    # Every other leg is untouched, and an unregistered target keeps the
    # placeholder (the fail-closed shape, never a silent whole-partition).
    assert len(resolved) == len(ADMISSION_PROBE)
    assert admission_probe_for("cv1835-u3s19xph") == ADMISSION_PROBE


# --- The 2026-11-06 acquisition + the ADVERSARIAL-S17 hardening ---


def test_s21plus_hydro_registered_and_admits_end_to_end():
    """The acquisition-20261106 lane: the delisted 2025-02-19 merge release
    closed the sixth rail (CVCtrl_H6HB70701, L=8,064,637)."""
    obs = _admitting_observations()
    obs["compile_time_line2"] = "Antminer H6HB70701"
    obs["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s21plus-hydro"]
    verdict = evaluate_cv1835_admission("cv1835-s21plus-hydro", obs)
    assert verdict.admitted
    assert verdict.reasons == ()


def test_incumbent_probe_newline_is_normalized_not_bypassed():
    """ADV-S17 M5: a device leg echoing 'present\\n' must classify as the
    incumbent, never sneak past an exact-compare gate to ADMIT."""
    obs = _admitting_observations()
    obs["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    obs["incumbent_vnish"] = "present\n"
    verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
    assert verdict.kind == "migrate_vnish_first"
    obs["incumbent_vnish"] = "absent"
    obs["incumbent_bos_ram"] = " present "
    assert evaluate_cv1835_admission("cv1835-s19kpro", obs).kind == "refused"


def test_mismatch_refusal_names_the_era_alternative():
    """ADV-S17 M6: the attribution refusal echoes the observed sha prefix and
    names the era-alternative route instead of a bare refusal."""
    obs = _admitting_observations()
    obs["p3_first_member_sha256"] = (
        "303ed5ed492cc9f99a8cc25d925ea88275d171ee54611059a7ec790d5dcb3d6a"
    )
    verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
    assert verdict.kind == "refused"
    assert any("303ed5ed492cc9f9" in r for r in verdict.reasons)
    assert any("BUILD ERA" in r for r in verdict.reasons)


def test_junk_probe_shapes_fail_closed_not_crash():
    """ADV-S17 LOW: non-integer sectors / non-string marker and efuse shapes
    are refusals, never exceptions or silent passes."""
    base = dict(_admitting_observations())
    base["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    for key, junk in (
        ("minerfs_sectors", "not-a-number"),
        ("marker_head_counts", "not-a-count"),
        ("marker_head_counts", ""),
        ("efuse_shadow", ["ff"]),
    ):
        obs = dict(base)
        obs[key] = junk
        try:
            verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
        except Exception as error:  # noqa: BLE001 - a crash is the bug
            raise AssertionError(f"{key}={junk!r} crashed: {error}") from error
        assert verdict.kind == "refused", f"{key}={junk!r} must refuse"


def test_marker_probe_command_counts_nonzero_bytes():
    """ADV-S19-02: the marker leg uses only core applets
    (head/base64/tr/wc) and observes a COUNT — no od anywhere (the stock
    busybox od has no -A/-t). Executed for real on a zero file and a
    written file."""
    import subprocess
    import tempfile
    from pathlib import Path

    from dcent_toolbox.core.cv1835_overlay_admission import ADMISSION_PROBE

    command = dict(ADMISSION_PROBE)["marker_head_counts"]
    assert "od" not in command, "the stock busybox od has no -A/-t — no od shapes"
    with tempfile.TemporaryDirectory() as root:
        marker = Path(root) / "mmcblk0p2"
        for content, expected in ((b"\x00" * 4096, "4096 0"), (b"\x00" * 4094 + b"\x01\x02", "4096 2")):
            marker.write_bytes(content)
            out = subprocess.run(
                ["sh", "-c", command.replace("/dev/mmcblk0p2", str(marker))],
                capture_output=True, text=True, check=True,
            ).stdout.strip()
            assert out == expected, (content[-4:], out)


def test_marker_leg_reads_p2_exactly_once():
    """S22-2: both marker counts must come from ONE read of p2. The old
    leg opened p2 twice and the evaluator only checked read#1's total, so
    read#1-ok + read#2-truncated-delivering-zeros observed "4096 0" and
    ADMITTED (ADVERSARIAL-S22 §S22-2, proven under the held busybox).
    With one read there is no second observation to diverge; this pin
    makes a future two-read regression structurally impossible to miss."""
    command = dict(ADMISSION_PROBE)["marker_head_counts"]
    assert command.count("/dev/mmcblk0p2") == 1, (
        "the marker leg must open p2 exactly once — the S22-2 fail-open "
        "window was exactly a second, unchecked read"
    )
    # The capture is a base64 round-trip: busybox ash 1.29.3 command
    # substitution DROPS NUL bytes (measured), so a raw-bytes variable
    # shape cannot work — the lossless carrier is load-bearing.
    assert "base64" in command


def test_marker_single_read_short_or_written_never_admits():
    """S22-2 evaluator pin: with one read there is no inconsistency to
    simulate — so pin the observation shapes a short or written SINGLE
    read produces, and that each refuses. "100 0" is the exact shape the
    old two-read fail-open forged from read#1-ok + read#2-empty; from one
    read it is what a truncated read honestly reports, and it REFUSES."""
    import subprocess
    import tempfile
    from pathlib import Path

    from dcent_toolbox.core.cv1835_overlay_admission import ADMISSION_PROBE

    command = dict(ADMISSION_PROBE)["marker_head_counts"]
    with tempfile.TemporaryDirectory() as root:
        marker = Path(root) / "mmcblk0p2"
        for content, observed_counts in (
            (b"\x00" * 100, "100 0"),                       # short, zeros
            (b"\x00" * 4094 + b"\x01\x02", "4096 2"),       # written
            (b"\x00" * 4090 + b"ab\n\n\n\n", "4096 6"),     # newline content
        ):
            marker.write_bytes(content)
            out = subprocess.run(
                ["sh", "-c", command.replace("/dev/mmcblk0p2", str(marker))],
                capture_output=True, text=True, check=True,
            ).stdout.strip()
            assert out == observed_counts, (observed_counts, out)
    base = dict(_admitting_observations())
    base["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    for observed_counts in ("100 0", "4096 2", "4096 6"):
        obs = dict(base)
        obs["marker_head_counts"] = observed_counts
        verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
        assert verdict.kind == "refused", observed_counts


def test_marker_leading_zero_spelling_is_unparseable():
    """S22-14: the applets' wc output never carries a leading zero, so
    "04096 0" (value-equal 4096) is an unparseable observation — never a
    total. The canonical-spelling pair is the exact shape both stock and
    host wc emit."""
    base = dict(_admitting_observations())
    base["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    for junk in ("04096 0", "4096 00", "04096 00"):
        obs = dict(base)
        obs["marker_head_counts"] = junk
        verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
        assert verdict.kind == "refused", junk
        assert any("never virgin" in r for r in verdict.reasons), junk


def test_marker_unreadable_never_virgin():
    """ADV-S19-03: the old fail-open — an empty/absent observation ADMITTED.
    Now every unparseable shape refuses."""
    base = dict(_admitting_observations())
    base["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    for junk in ("", "   ", "null", "0x10"):
        obs = dict(base)
        obs["marker_head_counts"] = junk
        verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
        assert verdict.kind == "refused", junk
        assert any("never virgin" in r for r in verdict.reasons), junk


def test_probe_legs_stay_busybox_sh_clean():
    """ADV-S19-01/04 + ADV-S20-03: the device leg runs stock busybox ash,
    not bash. Every probe command must parse under plain sh (no bashisms)
    and use ONLY binaries the stock rootfs ships — checked against the
    ACTUAL stock inventory (the frozen applet table of the held busybox
    1.29.3 plus its real /bin files), not a hand-written regex: the
    S20 red-team showed the old first-token regex never saw mid-pipeline
    words (sha256sum was absent from it entirely). Every leg a fake
    device can serve must EXECUTE. This is the portable host-sh layer;
    the held-stock-busybox execution layer lives in the stock-userland
    tests below (tests/stock_busybox_harness.py)."""
    import subprocess
    import tempfile
    from pathlib import Path

    from dcent_toolbox.core.cv1835_overlay_admission import ADMISSION_PROBE
    from tests.stock_busybox_harness import (
        stock_command_words,
        stock_vocabulary,
    )

    vocabulary = stock_vocabulary()
    with tempfile.TemporaryDirectory() as root:
        root = Path(root)
        (root / "mmcblk0p2").write_bytes(b"\x00" * 4096)
        for name, command in ADMISSION_PROBE:
            assert "<(" not in command and "<<<" not in command, name
            # ADV-S20-03 fix 1: EVERY command word in the pipeline (not
            # just the leg's first token) must be stock inventory.
            for word in stock_command_words(command):
                assert word in vocabulary, (
                    f"{name}: command word {word!r} is not in the stock "
                    "busybox applet table or the stock /bin file set"
                )
            check = subprocess.run(
                ["sh", "-n", "-c", command], capture_output=True, text=True,
            )
            assert check.returncode == 0, f"{name}: {check.stderr}"
        marker_cmd = dict(ADMISSION_PROBE)["marker_head_counts"]
        # S22-2: one read of p2 feeds both counts — a second read is the
        # fail-open window itself.
        assert marker_cmd.count("/dev/mmcblk0p2") == 1
        out = subprocess.run(
            ["sh", "-c", marker_cmd.replace("/dev/mmcblk0p2", str(root / "mmcblk0p2"))],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert out == "4096 0"




def test_marker_unreadable_partition_refuses_not_virgin():
    """ADV-S20-01: the one-count shape could not distinguish virgin from
    UNREADABLE (a missing p2 node counts 0 both ways). The two-count shape
    refuses '0 0' (unreadable) and '2048 0' (truncated) while '4096 0'
    stays virgin — executed against a real missing file too."""
    import subprocess
    import tempfile
    from pathlib import Path

    from dcent_toolbox.core.cv1835_overlay_admission import ADMISSION_PROBE

    command = dict(ADMISSION_PROBE)["marker_head_counts"]
    with tempfile.TemporaryDirectory() as root:
        missing = str(Path(root) / "does-not-exist")
        out = subprocess.run(
            ["sh", "-c", command.replace("/dev/mmcblk0p2", missing)],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert out == "0 0", out
    base = dict(_admitting_observations())
    base["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    for observed_counts, must_refuse in (("0 0", True), ("2048 0", True), ("4096 0", False)):
        obs = dict(base)
        obs["marker_head_counts"] = observed_counts
        verdict = evaluate_cv1835_admission("cv1835-s19kpro", obs)
        if must_refuse:
            assert verdict.kind == "refused", observed_counts
        else:
            assert verdict.admitted, (observed_counts, verdict.reasons)


def test_empty_efuse_observation_refuses():
    """ADV-S20-02: cat on an unreadable sysfs node yields '' — never an
    all-zero shadow; it refuses (the S19 comment claimed this and lied)."""
    base = dict(_admitting_observations())
    base["p3_first_member_sha256"] = CV1835_STOCK_P3_REFERENCES["cv1835-s19kpro"]
    base["efuse_shadow"] = ""
    verdict = evaluate_cv1835_admission("cv1835-s19kpro", base)
    assert verdict.kind == "refused"
    assert any("unreadable refuses" in r for r in verdict.reasons)


def test_parted_m_consumer_exists_and_parses_the_machine_format():
    """ADV-S20-04: the gpt_first_lbas leg names a host-side consumer — this
    is it. The fixture follows the parted -m machine format the S20 red-team
    verified byte-identical between the stock parted 3.2 and host 3.6."""
    from dcent_toolbox.core.cv1835_overlay_admission import (
        STOCK_GPT_FIRST_LBAS,
        parse_parted_m_output,
    )

    rows = ["BYT;", "/dev/mmcblk0:15.5GB:scsi:512:512:gpt:Generic SD;"]
    order = ["kernel", "marker", "minerfs", "sig", "config", "miner", "nvdata"]
    for index, name in enumerate(order):
        rows.append(f"{index + 1}:{STOCK_GPT_FIRST_LBAS[name]}s:123s:1.0MB::{name}:")
    text = "\n".join(rows) + "\n"
    mapping = parse_parted_m_output(text)
    assert mapping == STOCK_GPT_FIRST_LBAS
    # junk rows skip; the evaluator's missing-label comparison refuses gaps
    assert parse_parted_m_output("garbage\n1:x:2:y") == {}


# --- The stock-userland execution gate (ADV-S19-04 / ADV-S20-03) -------------
#
# The S19/S20 red-teams' demand: on-device executability is proven by
# executing the legs under the HELD stock userland (busybox 1.29.3 ash +
# applets + the static aarch64 parted), not the host dash/GNU pair.
# tests/stock_busybox_harness.py assembles that userland from the held
# extraction under qemu-arm and skips with the FULL diagnosis (every
# loader attempt's rc/output/guest-syscall count) where it cannot run —
# never a fake green. The frozen-inventory checks are portable and run
# everywhere; the execution tests need the held corpus (gitignored —
# does not ride worktrees) plus qemu-user and an armhf loader.


def test_frozen_stock_inventory_covers_every_probe_command_word():
    """ADV-S20-03 (static half): the allowlist is pinned against the
    ACTUAL stock inventory — the frozen applet table of the held busybox
    1.29.3 plus its real /bin files — and every command word in every
    leg (substitutions opened, all pipeline segments) must be in it.
    partx/xxd (the S19/S20 named non-stock tools) are provably absent,
    so a future leg using them fails here on every host, corpus or not."""
    from tests.stock_busybox_harness import (
        FROZEN_STOCK_APPLETS,
        stock_command_words,
        stock_vocabulary,
    )

    vocabulary = stock_vocabulary()
    # The frozen table is the measured held-busybox inventory: the probe
    # heads it must carry, and the named non-stock tools it must not.
    for required in ("sh", "ash", "head", "tr", "wc", "printf", "sha256sum",
                     "uname", "sed", "grep", "cat", "test", "dd"):
        assert required in vocabulary, required
    for forbidden in ("partx", "xxd"):
        assert forbidden not in vocabulary, forbidden
    assert len(FROZEN_STOCK_APPLETS) == len(set(FROZEN_STOCK_APPLETS))

    probes = [dict(ADMISSION_PROBE)]
    probes.append(dict(admission_probe_for("cv1835-s19kpro")))
    for probe in probes:
        for name, command in probe.items():
            words = stock_command_words(command)
            assert words, name
            for word in words:
                assert word in vocabulary, f"{name}: {word!r}"


def test_stock_inventory_frozen_table_matches_live_busybox():
    """ADV-S20-03 (live half): wherever the harness can run, the frozen
    table equals the LIVE ``busybox --list`` of the held binary — an
    extraction swap cannot change the on-device applet set under a
    passing suite (drift here is a failure, never a skip)."""
    from tests.stock_busybox_harness import (
        FROZEN_STOCK_APPLETS,
        require_stock_userland,
    )

    harness = require_stock_userland()
    assert harness.applet_inventory() == FROZEN_STOCK_APPLETS


def test_marker_two_count_leg_executes_under_stock_busybox():
    """ADV-S19-02/03 + ADV-S20-01 + S22-2 under the REAL stock userland:
    the single-read marker two-count leg executes on the held busybox
    1.29.3 (stock ash parsing, stock head/base64/tr/wc applets — nothing
    host-side) and observes virgin '4096 0', written '4096 2', short
    '100 0' and unreadable '0 0' exactly as the evaluator's shapes
    demand. The newline-content case is the NUL-losslessness proof: a
    raw-bytes variable shape would drop the NULs and misreport it
    (measured — busybox ash command substitution drops NUL bytes), and
    the base64 carrier keeps both counts over the SAME captured bytes."""
    import tempfile
    from pathlib import Path

    from tests.stock_busybox_harness import require_stock_userland

    harness = require_stock_userland()
    command = dict(ADMISSION_PROBE)["marker_head_counts"]
    assert command.count("/dev/mmcblk0p2") == 1  # the S22-2 one-read law
    with tempfile.TemporaryDirectory() as root:
        marker = Path(root) / "mmcblk0p2"
        cases = (
            (b"\x00" * 4096, "4096 0"),
            (b"\x00" * 4094 + b"\x01\x02", "4096 2"),
            (b"\x00" * 100, "100 0"),
            (b"\x00" * 4090 + b"ab\n\n\n\n", "4096 6"),
            (b"\xff" * 4096, "4096 4096"),
        )
        for content, expected in cases:
            marker.write_bytes(content)
            result = harness.run_sh(
                command.replace("/dev/mmcblk0p2", str(marker))
            )
            assert result.returncode == 0, result.stderr
            assert result.out == expected, (result.stdout, result.stderr)
        missing = str(Path(root) / "does-not-exist")
        result = harness.run_sh(command.replace("/dev/mmcblk0p2", missing))
        assert result.out == "0 0", (result.stdout, result.stderr)


def test_p3_sha_leg_executes_under_stock_busybox():
    """The attribution leg under the REAL stock userland: busybox
    head|sha256sum (its '<sha>  -' shape) over the pinned first-member
    length of a fixture reproduces the exact digest — the evaluator's
    attribution input end to end."""
    import hashlib
    import tempfile
    from pathlib import Path

    from tests.stock_busybox_harness import require_stock_userland

    harness = require_stock_userland()
    length = CV1835_STOCK_P3_FIRST_MEMBER_BYTES["cv1835-s19kpro"]
    command = dict(admission_probe_for("cv1835-s19kpro"))["p3_first_member_sha256"]
    assert f"head -c {length}" in command
    payload = bytes(range(256)) * 40  # 10240 bytes; probe reads a prefix
    with tempfile.TemporaryDirectory() as root:
        p3 = Path(root) / "mmcblk0p3"
        p3.write_bytes(payload)
        result = harness.run_sh(
            command.replace("/dev/mmcblk0p3", str(p3))
        )
        assert result.returncode == 0, result.stderr
        expected = hashlib.sha256(payload[:length]).hexdigest()
        assert result.out == f"{expected}  -", result.stdout


def test_every_probe_leg_executes_under_stock_ash():
    """ADV-S19-04 (the actual demand): every ADMISSION_PROBE leg EXECUTES
    under the stock /bin/sh — busybox ash, stock PATH only. Device-only
    paths absent on the host (/sys nodes, /dev/mmcblk0*, compile_time)
    produce exactly the fail-closed shapes a device with missing nodes
    reports; what must NEVER appear is rc 127 (command not found — the
    dead-on-arrival class) or a bashism parse error."""
    from tests.stock_busybox_harness import require_stock_userland

    harness = require_stock_userland()
    for name, command in admission_probe_for("cv1835-s19kpro"):
        result = harness.run_sh(command)
        assert result.returncode in (0, 1), (
            f"{name}: rc={result.returncode} (127 = not found — the DoA "
            f"class) stdout={result.stdout!r} stderr={result.stderr!r}"
        )
        assert "not found" not in result.stderr, (name, result.stderr)
        assert "syntax error" not in result.stderr, (name, result.stderr)


def test_stock_userland_executes_stock_arm_binaries_only():
    """The qemu-user trap the harness exists to close: a guest execve
    falls through to the host kernel, so a host PATH would silently run
    host x86 binaries. The harness PATH is stock-only and the applet
    farm points at the held busybox — proven by ``arch``/``uname -m``
    reporting the STOCK ARM machine string from inside a pipeline."""
    from tests.stock_busybox_harness import require_stock_userland

    harness = require_stock_userland()
    identity = harness.run_sh("arch | tr -d '\\n'; echo; uname -m")
    assert "armv7l" in identity.stdout, (
        f"a non-ARM binary executed — host leak: {identity.stdout!r}"
    )
    assert harness.loader_label, "the disclosure must name the substrate"
    assert harness.substrate_disclosure


def test_parted_leg_executes_stock_parted_through_the_consumer():
    """ADV-S20-03/04 closed end to end: the gpt_first_lbas leg runs the
    REAL stock parted (the held static aarch64 3.2 binary, exec'd from
    the stock sh) against a synthetic image built to the stock GPT law,
    and its machine output parses through the production consumer to
    exactly STOCK_GPT_FIRST_LBAS. The stock parted identity is pinned
    (3.2) — host parted is 3.6 and can never appear (stock-only PATH)."""
    import subprocess
    import tempfile
    from pathlib import Path

    from dcent_toolbox.core.cv1835_overlay_admission import (
        STOCK_GPT_FIRST_LBAS,
        parse_parted_m_output,
    )
    from tests.stock_busybox_harness import require_stock_userland

    harness = require_stock_userland()
    version = harness.run_sh("parted --version 2>&1 | sed -n 1p")
    assert version.out.startswith("parted (GNU parted) 3.2"), version.stdout

    order = list(STOCK_GPT_FIRST_LBAS.items())
    with tempfile.TemporaryDirectory() as root:
        image = Path(root) / "gpt.img"
        subprocess.run(
            ["truncate", "-s", "80M", str(image)], check=True
        )
        subprocess.run(
            ["parted", "-s", str(image), "mklabel", "gpt"],
            check=True, capture_output=True,
        )
        for index, (label, start) in enumerate(order):
            end = order[index + 1][1] - 1 if index + 1 < len(order) else 155_647
            subprocess.run(
                ["parted", "-s", str(image), "mkpart", label,
                 f"{start}s", f"{end}s"],
                check=True, capture_output=True,
            )
        command = dict(admission_probe_for("cv1835-s19kpro"))["gpt_first_lbas"]
        result = harness.run_sh(
            command.replace("/dev/mmcblk0", str(image))
        )
        assert result.returncode == 0, result.stderr
        mapping = parse_parted_m_output(result.stdout)
        assert mapping == STOCK_GPT_FIRST_LBAS, mapping
