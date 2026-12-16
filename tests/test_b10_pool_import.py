"""B10-02 provisioning controls, with held configuration values confined to a blind child."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

INPUTS = Path(__file__).resolve().parents[3] / "tools/trackb/b10/import"
ARTIFACTS = json.loads((INPUTS / "held-inputs.json").read_text())
POOLS = json.loads((INPUTS / "expected-fields.json").read_text())["pools"]
DIALECTS = ("braiinsos", "luxos", "vnish", "epic")


def source(dialect, entries):
    if dialect == "vnish":
        return json.dumps({"miner": {"pools": entries}}).encode()
    aliases = {"worker": "login", "url": "pool"} if dialect == "epic" else {"worker": "user"}
    header = "stratum_configs" if dialect == "epic" else "group.pool"
    text = 'coin = "btc"\n' if dialect == "epic" else "[autotuning]\npower_target = 9999\n"
    for entry in entries:
        text += f"\n[[{header}]]\n"
        for key, value in entry.items():
            text += f"{aliases.get(key, key)} = {json.dumps(value, ensure_ascii=False)}\n"
    return text.encode()


@pytest.mark.parametrize("dialect", DIALECTS)
@pytest.mark.parametrize("case", ["ordinary", "escaped-failovers", "malformed", "redacted", "mixed"])
def test_dialect(tmp_path, dialect, case):
    from dcent_toolbox.core import config_migration
    from dcent_toolbox.core.first_boot_pool_policy import migrate_first_boot_pools

    rows = [dict(row) for row in POOLS[:3 if case == "escaped-failovers" else 1]]
    if case == "malformed":
        rows[0].pop("url")
    elif case == "redacted":
        rows[0]["password"] = "***"
    elif case == "mixed":
        rows.append({"worker": "fixture.invalid"})
    raw = source(dialect, rows)
    if case in ("malformed", "redacted", "mixed"):
        with pytest.raises(ValueError):
            migrate_first_boot_pools(raw, dialect)
        return

    path = tmp_path / "input"
    path.write_bytes(raw)
    result = subprocess.run(
        [sys.executable, "-m", "dcent_toolbox", "--json", "migrate-config", "--from", dialect, str(path)],
        cwd=tmp_path, capture_output=True, timeout=30, check=False,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1",
             "PYTHONPATH": str(Path(config_migration.__file__).resolve().parents[2])},
    )
    if result.returncode:
        diagnostic = (result.stderr or result.stdout).decode(errors="replace").splitlines()
        pytest.fail(f"Synthetic {dialect} CLI exited {result.returncode}: {diagnostic[-1:]}")
    config = json.loads(result.stdout)
    expected = [{"url": row["url"], "user": row["worker"], "password": row["password"]} for row in rows]
    assert config["pools"] == expected
    actual = migrate_first_boot_pools(raw, dialect)
    assert [(p.url, p.worker, p.password) for p in actual.pools] == [
        (row["url"], row["worker"], row["password"]) for row in rows
    ]


@pytest.mark.parametrize("dialect", ["braiinsos", "luxos"])
def test_disabled_group_entry_may_be_incomplete(dialect):
    from dcent_toolbox.core.first_boot_pool_policy import migrate_first_boot_pools

    result = migrate_first_boot_pools(source(dialect, [{"enabled": False}, POOLS[0]]), dialect)
    assert len(result.pools) == 1 and result.pools[0].url == POOLS[0]["url"]


@pytest.mark.parametrize("dialect", DIALECTS)
def test_invalid_utf8_is_refused(dialect):
    from dcent_toolbox.core.first_boot_pool_policy import migrate_first_boot_pools

    with pytest.raises(ValueError, match="Invalid source pool"):
        migrate_first_boot_pools(source(dialect, POOLS[:1]).replace(b"fixture.", b"\xff"), dialect)


def sha256(path):
    with path.open("rb") as stream:
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(2**20), b""):
            digest.update(chunk)
        return digest.hexdigest()


def release_public_key():
    """Operator D1 public pin, independently checked against both published encodings."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    raw = bytes.fromhex(ARTIFACTS["publisher_raw_public_key_hex"])
    public = Ed25519PublicKey.from_public_bytes(raw)
    for encoding, pin in ((serialization.Encoding.DER, "publisher_spki_der_sha256"),
                          (serialization.Encoding.PEM, "publisher_spki_pem_sha256")):
        encoded = public.public_bytes(encoding, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert hashlib.sha256(encoded).hexdigest() == ARTIFACTS[pin]
    return raw


def verified_legacy_image(tmp_path, monkeypatch, row):
    image = Path(ARTIFACTS["directory"]) / row["asset"]
    if not image.exists():
        pytest.skip("held v0.9.0-beta.1 signed image pair unavailable")
    signature = image.with_suffix(".img.sig")
    assert sha256(image) == row["image_sha256"]
    assert sha256(signature) == row["signature_sha256"]
    assert sha256(image.parent / "SHA256SUMS") == ARTIFACTS["custody_manifest_sha256"]
    public = release_public_key()
    # The normal Toolbox key loader sees this test-owned public value alone.
    monkeypatch.setattr(os, "environ", {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(tmp_path),
                                       "DCENT_RELEASE_PUBKEY_HEX": public.hex()})
    return image, signature


@pytest.mark.parametrize("row", ARTIFACTS["rows"], ids=lambda row: row["target"])
def test_signed_legacy_media(tmp_path, monkeypatch, row):
    """Historical pristine release -> public preparation -> independent DATA and source readback."""
    from dcent_toolbox.core import current_sd_first_boot as first

    target = row["target"]
    image, signature = verified_legacy_image(tmp_path, monkeypatch, row)
    operator = tmp_path / "operator"
    operator.mkdir(mode=0o700)
    pools = operator / "synthetic"
    pools.write_bytes(source(row["dialect"], POOLS))
    jobs = tmp_path / "jobs"
    jobs.mkdir(mode=0o700)
    version, channel = ARTIFACTS["version"], ARTIFACTS["wire_channel"]
    prepared = first.prepare_first_boot(
        image, target, version=version, channel=channel, pools=pools,
        source_firmware=row["dialect"], output=jobs / "configured",
    )
    output = Path(prepared["output_image"])
    checked = assert_readback(image, output, prepared, target, version, channel, row["prepared_schema"], False)
    assert sha256(image) == row["image_sha256"] and sha256(signature) == row["signature_sha256"]
    print(json.dumps({"board_target": target, "dialect": row["dialect"], "version": version,
                      "signed_channel": channel, "source_image_sha256": row["image_sha256"],
                      "consumer_sha256": prepared["consumers"]["pool_consumer"]["sha256"],
                      "prepared_schema": checked["schema"], "prepared_image_sha256": sha256(output),
                      "ordered_pools_equal": True, "non_pool_settings_equal": True,
                      "firmware_bytes_equal": True, "pool_count": prepared["pool_count"]}))


def assert_readback(image, output, prepared, target, version, channel, schema, enabled):
    from dcent_toolbox.core import bm1396_sd_media, current_native_release
    from dcent_toolbox.core import current_sd_install as install
    from dcent_toolbox.core import current_sd_update as media

    checked = install.inspect_current_sd_install(output, target, version=version, channel=channel)
    assert checked["schema"] == schema
    assert checked["immutable_firmware_reconstructed_and_authenticated"]
    assert checked["operator_data_publisher_authenticated"] is False
    actual = output.read_bytes()
    pristine = image.read_bytes()
    offset = prepared["data_offset"]
    end = offset + media.DATA_BYTES
    firmware_equal = actual[:offset] == pristine[:offset] and actual[end:] == pristine[end:]
    assert firmware_equal, "Prepared firmware differs outside DATA"
    fs, _report, names = media.data_reader(actual[offset:end], prepared["data_uuid"], target=target)
    config = current_native_release.tomllib.loads(fs.content(names[b"dcentrald.toml"]["inode"])[1].decode())
    reader = bm1396_sd_media if target in bm1396_sd_media.TARGETS else current_native_release
    root = reader.native_contents(pristine, target)[0]
    expected = current_native_release.tomllib.loads(root.read("etc/dcentrald.toml").decode())
    assert expected["mining"]["enabled"] is enabled
    assert expected["thermal"]["fan_max_pwm"] <= 30
    expected["pool"].update(POOLS[0])
    expected["pool"]["failover1"], expected["pool"]["failover2"] = POOLS[1:]
    settings_equal = config == expected
    assert settings_equal, "Prepared settings differ from the independent field oracle"
    assert prepared["consumers"]["pool_consumer"] == media.pin(root.read("etc/init.d/S82dcentrald"))
    return checked


@pytest.mark.parametrize("version,enabled", [("0.9.0", False), ("0.10.0", False),
                                             ("0.11.0-rc.1", True), ("0.11.0", True)])
def test_generation(version, enabled):
    from dcent_toolbox.core.native_sd_mining_default import check_mining_default

    config = {"mining": {"enabled": enabled}, "pool": {"url": "", "worker": ""}}
    assert check_mining_default(config, version) is enabled
    config["mining"]["enabled"] = not enabled
    with pytest.raises(ValueError, match="generation"):
        check_mining_default(config, version)


@pytest.mark.parametrize("alternate", ["url", "worker", "sv2_url", "failover1", "failover2"])
def test_a7_defaults_wait_for_owner_pool(alternate):
    from dcent_toolbox.core.native_sd_mining_default import check_mining_default

    pool = {"url": "", "worker": "", alternate: "existing"}
    with pytest.raises(ValueError, match="blank primary"):
        check_mining_default({"mining": {"enabled": True}, "pool": pool}, "0.11.0")


MATRIX = json.loads((INPUTS / "cases.json").read_text())
SIGNED_CASES = [
    pytest.param(target, case, id=f"{family}-{case}")
    for family, target in MATRIX["families"].items() for case in MATRIX["cases"]
]


def release_fixture(target, case):
    index = Path(MATRIX["fixture_index"])
    if not index.is_file():
        pytest.skip("WP-24d/WP-36 signed fixture index and audited first-boot consumers pending")
    rows = json.loads(index.read_text())["rows"]
    matches = [r for r in rows if (r["target"], r["case"]) == (target, case)]
    assert len(matches) == 1
    row = matches[0]
    image = Path(row["image"])
    assert image.is_file() and image.suffix == ".img" and sha256(image) == row["image_sha256"]
    assert row["wire_channel"] in ("beta", "stable")
    return row, image


@pytest.mark.parametrize("target,case", SIGNED_CASES)
def test_signed_first_boot(tmp_path, monkeypatch, target, case):
    from dcent_toolbox.core import current_sd_first_boot as first
    from dcent_toolbox.core import current_sd_update as media

    row, image = release_fixture(target, case)
    # The independent trust is the D1 publisher. Base Toolbox carries a different baked key.
    monkeypatch.setattr(os, "environ", {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(tmp_path),
                                       "DCENT_RELEASE_PUBKEY_HEX": release_public_key().hex()})
    version, channel = row["version"], row["wire_channel"]
    assert version == ("0.10.0" if case in ("legacy", "swapped-legacy") else "0.11.0")
    inputs, jobs = tmp_path / "operator", tmp_path / "jobs"
    inputs.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pools = inputs / "synthetic"
    pools.write_bytes(source("braiinsos", POOLS))
    output = jobs / "prepared"
    kwargs = dict(version=version, channel=channel, pools=pools, source_firmware="braiinsos", output=output)

    if case in ("swapped-legacy", "swapped-a7", "wrong-consumer"):
        reason = "audited first-boot pool consumer" if case == "wrong-consumer" else "release generation"
        with pytest.raises(first.custody.CopyError, match=reason) as error:
            first.prepare_first_boot(image, target, **kwargs)
        assert error.value.outcome["accepted"] is False
        assert not output.exists()
    elif case == "corrupt-readback":
        write = first.custody._write

        def faulty_write(directory, name, chunks):
            if name.endswith(".img"):
                raw = b"".join(chunks)
                chunks = (bytes([raw[0] ^ 1]), memoryview(raw)[1:])
            write(directory, name, chunks)

        monkeypatch.setattr(first.custody, "_write", faulty_write)
        with pytest.raises(first.custody.CopyError) as error:
            first.prepare_first_boot(image, target, **kwargs)
        assert error.value.outcome["output_created"] is True
        assert error.value.outcome["accepted"] is False
        assert not list(output.glob("*.first-boot.json"))
    else:
        prepared = first.prepare_first_boot(image, target, **kwargs)
        assert prepared["consumers"]["pool_consumer"]["sha256"] == row["consumer_sha256"]
        assert_readback(image, Path(prepared["output_image"]), prepared, target,
                        version, channel, media.SCHEMA, case == "a7")
    assert sha256(image) == row["image_sha256"]


def test_native_a7_intake(tmp_path):
    """Run on the released base and combined candidate with the same authenticated bytes."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from dcent_toolbox.core import current_native_release

    target = MATRIX["families"]["bm1398"]
    row, image = release_fixture(target, "a7")
    public = tmp_path / "release.pub"
    public.write_bytes(Ed25519PublicKey.from_public_bytes(release_public_key()).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    assert row["version"] == "0.11.0"
    checked = current_native_release.validate_current_native_release(
        image, target, version=row["version"], channel=row["wire_channel"], pubkey=public)
    assert checked["release_authentication_verified"] and checked["image_sha256"] == row["image_sha256"]


@pytest.mark.parametrize("dialect", DIALECTS)
def test_provisioning_writer_refuses_partial_projection(dialect):
    """Regression at the existing writer, green after the Toolbox owner applies the integration hook."""
    from dcent_toolbox.core import current_sd_first_boot as first

    if "first_boot_pool_policy" not in Path(first.__file__).read_text():
        pytest.skip("requires unmerged cross-lane toolbox-safety/current_sd_first_boot.py patch (first_boot_pool_policy)")
    default = b'[mining]\nenabled = false\n[pool]\nurl = ""\nworker = ""\n'
    raw = source(dialect, [POOLS[0], {"worker": "synthetic.bad"}])
    with pytest.raises(ValueError):
        first._pool_config(default, raw, dialect)


@pytest.mark.parametrize("row", ARTIFACTS["rows"], ids=lambda row: row["target"])
def test_signed_first_boot_refuses_partial_active(tmp_path, monkeypatch, row):
    """A valid signed release reaches its consumer; a broken active sibling creates no output."""
    from dcent_toolbox.core import current_sd_first_boot as first

    if "first_boot_pool_policy" not in Path(first.__file__).read_text():
        pytest.skip("requires unmerged cross-lane toolbox-safety/current_sd_first_boot.py patch (first_boot_pool_policy)")
    target, dialect = row["target"], row["dialect"]
    image, signature = verified_legacy_image(tmp_path, monkeypatch, row)
    inputs, jobs = tmp_path / "operator", tmp_path / "jobs"
    inputs.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pools = inputs / "synthetic"
    pools.write_bytes(source(dialect, [POOLS[0], {"worker": "fixture.incomplete"}]))
    pool_digest = sha256(pools)
    output = jobs / "configured"
    reason = {"braiinsos": "complete active pool entries", "luxos": "complete active pool entries",
              "vnish": "Malformed active JSON pool", "epic": "Each ePIC pool needs a URL"}[dialect]
    with pytest.raises(first.custody.CopyError, match=reason) as refused:
        first.prepare_first_boot(image, target, version=ARTIFACTS["version"], channel=ARTIFACTS["wire_channel"],
                                 pools=pools, source_firmware=dialect, output=output)
    assert refused.value.outcome["output_created"] is False and refused.value.outcome["accepted"] is False
    assert not output.exists() and sha256(pools) == pool_digest
    assert sha256(image) == row["image_sha256"] and sha256(signature) == row["signature_sha256"]


@pytest.mark.parametrize("case", ["wrong-target", "wrong-version", "stale-consumer-pin"])
def test_signed_public_intake_refuses_mismatch(tmp_path, monkeypatch, case):
    from dcent_toolbox.core import current_sd_first_boot as first

    row = next(r for r in ARTIFACTS["rows"] if r["target"] == "am2-s19")
    image, signature = verified_legacy_image(tmp_path, monkeypatch, row)
    inputs, jobs = tmp_path / "operator", tmp_path / "jobs"
    inputs.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pools = inputs / "synthetic"
    pools.write_bytes(source("epic", POOLS))
    target, version = row["target"], ARTIFACTS["version"]
    if case == "wrong-target":
        target = "am2-t19"
        reason = "exact native SD root/data storage identity differs"
    elif case == "wrong-version":
        version = "0.11.0"
        reason = "runtime manifest board/channel/version mismatch|native root version differs"
    else:
        # Present the real signed historical consumer to a policy pinned to a
        # different reviewed consumer. This injects stale policy, not fake firmware.
        assert first.SUPERVISOR != first.PUBLISHED_090_SUPERVISOR
        monkeypatch.setattr(first, "PUBLISHED_090_SUPERVISOR", first.SUPERVISOR)
        reason = "no audited first-boot pool consumer"
    with pytest.raises(first.custody.CopyError, match=reason) as refused:
        first.prepare_first_boot(image, target, version=version, channel=ARTIFACTS["wire_channel"],
                                 pools=pools, source_firmware="epic", output=jobs / "out")
    assert refused.value.outcome["accepted"] is False and refused.value.outcome["output_created"] is False
    assert not (jobs / "out").exists()
    assert sha256(image) == row["image_sha256"] and sha256(signature) == row["signature_sha256"]


@pytest.mark.parametrize("target,reason", [
    ("am2-s19", "exact derived current-media schema/identity required"),
    ("am1-s9se", "exact data-preserving current-media schema/identity required"),
])
def test_signed_public_prepared_data_tamper(tmp_path, monkeypatch, target, reason):
    import mmap

    from dcent_toolbox.core import current_sd_first_boot as first
    from dcent_toolbox.core import current_sd_install as install
    from dcent_toolbox.core import current_sd_update as media

    row = next(r for r in ARTIFACTS["rows"] if r["target"] == target)
    image, signature = verified_legacy_image(tmp_path, monkeypatch, row)
    inputs, jobs = tmp_path / "operator", tmp_path / "jobs"
    inputs.mkdir(mode=0o700)
    jobs.mkdir(mode=0o700)
    pools = inputs / "synthetic"
    pools.write_bytes(source(row["dialect"], POOLS))
    options = dict(version=ARTIFACTS["version"], channel=ARTIFACTS["wire_channel"],
                   pools=pools, source_firmware=row["dialect"])
    reviewed = first.prepare_first_boot(image, target, **options)
    offset = reviewed["data_offset"]
    write = first.custody._write
    edits = []

    def change_written_pool(directory, name, chunks):
        write(directory, name, chunks)
        if name.endswith(".img"):
            fd = os.open(name, os.O_RDWR | os.O_NOFOLLOW, dir_fd=directory.fd)
            with os.fdopen(fd, "r+b") as stream, mmap.mmap(stream.fileno(), 0) as content:
                marker = POOLS[0]["url"].encode()
                pos = content.find(marker, offset, offset + media.DATA_BYTES)
                assert pos >= offset and content.find(marker, pos + 1, offset + media.DATA_BYTES) == -1
                index = pos + marker.index(b"p1.example") + 1
                content[index] = ord("9")
                content.flush()
                edits.append(index)
                os.fsync(stream.fileno())

    monkeypatch.setattr(first.custody, "_write", change_written_pool)
    output = jobs / "prepared"
    with pytest.raises(first.custody.CopyError, match=reason) as refused:
        first.prepare_first_boot(image, target, output=output, expected=reviewed, **options)
    assert len(edits) == 1 and refused.value.outcome["output_created"] is True
    assert refused.value.outcome["accepted"] is False and refused.value.outcome["partial_output_preserved"] is True
    assert not list(output.glob("*.first-boot.json"))
    with pytest.raises(ValueError, match=reason):
        install.inspect_current_sd_install(output / image.name, target, version=options["version"],
                                           channel=options["channel"])
    assert sha256(image) == row["image_sha256"] and sha256(signature) == row["signature_sha256"]


def blind_record(tmp_path, dialect, source_root=None):
    # Never attach captured output (including CLI stderr and exception locals) to a failed assertion.
    command = [sys.executable, "-I", str(INPUTS / "blind_pool_cli.py"), dialect]
    if source_root:
        command.append(str(source_root))
    process = subprocess.run(
        command, cwd=tmp_path,
        stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=45,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(tmp_path), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    try:
        data = json.loads(process.stdout)
        results = {"matched", "projection_mismatch", "source_not_admissible", "invalid_cli_projection",
                   "blind_run_failed", "unavailable", "custody_mismatch"}
        labels = {"device_suffix", "split_weights", "no_tuning_intent", "missing_password",
                  "redacted_password", "other"}
        safe = {"dialect": dialect, "result": data["result"] if data["result"] in results else "blind_run_failed"}
        digest = data.get("sha256", "")
        if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
            safe["sha256"] = digest
        for key in ("bytes", "source_count", "cli_count", "cli_rc", "serializer_count", "empty_url_count",
                    "ineligible_v1_count", "repeated_identity_count"):
            if type(data.get(key)) is int:
                safe[key] = data[key]
        for key in ("unchanged", "v1", "unredacted", "ordered_fields_equal", "pool_projection_only", "warning_slots_equal",
                    "serializer_accepted", "serialized_pools_equal"):
            if type(data.get(key)) is bool:
                safe[key] = data[key]
        safe["warnings"] = sorted({w for w in data.get("warnings", ()) if w in labels})
        if data.get("source_issue") in {"invalid_encoding", "invalid_toml", "invalid_json", "missing_projection_fields", "invalid_projection"}:
            safe["source_issue"] = data["source_issue"]
    except (ValueError, KeyError, TypeError):
        pytest.fail("Blind child produced no categorical receipt", pytrace=False)
    print(json.dumps(safe))
    if process.returncode != 0:
        pytest.fail("Blind comparison child did not complete", pytrace=False)
    return safe


@pytest.mark.parametrize("dialect", DIALECTS)
def test_held_dialect_blind(tmp_path, dialect):
    safe = blind_record(tmp_path, dialect)
    if safe["result"] != "matched":
        pytest.fail(f"{dialect}: {safe['result']}", pytrace=False)


@pytest.mark.parametrize("dialect", DIALECTS)
def test_held_provisioning_disposition(tmp_path, dialect):
    """Compare capture-specific eligibility and the candidate writer independently."""
    from dcent_toolbox.core import current_sd_first_boot as first

    safe = blind_record(tmp_path, dialect, Path(first.__file__).resolve().parents[2])
    assert safe["unchanged"] is True
    pins = {"braiinsos": "1b3b443c70ab43a6700c228ebb5baec1f23d559ad1db1d5aaeb07dec1fcb05a1",
            "vnish": "502f09386c89ddf0c6d6da6679c6e965999fa611728e610c2ffd49266d401f3a"}
    if dialect in pins:
        assert safe["sha256"] == pins[dialect]
        assert safe["result"] == "source_not_admissible"
        assert safe["serializer_accepted"] is False
        if dialect == "braiinsos":
            assert safe["cli_rc"] == 1 and safe["cli_count"] == 0 and safe["source_issue"]
        else:
            assert safe["source_count"] == 3 and safe["cli_count"] == 2 and safe["ineligible_v1_count"] > 0
    else:
        assert safe["result"] == "matched" and safe["serializer_accepted"] is True
        assert safe["source_count"] == safe["cli_count"] == safe["serializer_count"] == 1
        assert safe["serialized_pools_equal"] and safe["warning_slots_equal"]
