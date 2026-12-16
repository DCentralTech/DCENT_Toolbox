"""Read the pinned updater package without extraction or execution."""
import hashlib
import json
import tarfile
from pathlib import Path

import pytest

RECORDS = Path(__file__).resolve().parents[3] / "internal development notes"


def check_member(parent, member):
    path = Path(parent["path"])
    with path.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == parent["sha256"]
    with tarfile.open(path) as archive:
        entries = [m for m in archive if m.name == member["name"]]
        assert len(entries) == 1 and entries[0].isfile()
        assert entries[0].size == member["size"]
        with archive.extractfile(entries[0]) as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != member["sha256"]:
                raise ValueError("member digest mismatch")


def test_pinned_member_and_corrupted_digest():
    rows = json.loads((RECORDS / "update_sources.json").read_text())["rows"]
    packages = [r for r in rows if r["id"].startswith("braiins-")]
    assert {r["id"] for r in packages} == {"braiins-26.08.1-aml", "braiins-26.10-aml-nand"}
    for row in packages:
        check_member(row["parent"], row["member"])
        with pytest.raises(ValueError, match="member digest mismatch"):
            check_member(row["parent"], row["member"] | {"sha256": "0" * 64})


def test_independent_archive_locators():
    import subprocess

    rows = json.loads((RECORDS / "update_sources.json").read_text())["rows"]
    assert len({row["id"] for row in rows}) == len(rows) == 6
    for row in rows:
        parent, member = Path(row["parent"]["path"]), row["member"]
        if row["id"].startswith("braiins-"):
            # A second archive implementation resolves the exact reviewed range.
            raw = subprocess.check_output(["tar", "-xOf", parent, "--", member["name"]])
            assert hashlib.sha256(raw).hexdigest() == member["sha256"]
            lines = raw.splitlines(keepends=True)
            for span in row["locator_digests"]:
                section = b"".join(lines[span["first_line"] - 1:span["last_line"]])
                assert section and hashlib.sha256(section).hexdigest() == span["sha256"]
        elif row["id"].startswith("epic-"):
            with subprocess.Popen(["unzip", "-p", parent, member], stdout=subprocess.PIPE) as process:
                assert hashlib.file_digest(process.stdout, "sha256").hexdigest() == row["member_sha256"]
                assert process.wait() == 0
            with Path(row["extracted_member"]["path"]).open("rb") as stream:
                assert hashlib.file_digest(stream, "sha256").hexdigest() == row["extracted_member"]["sha256"]
        else:
            manifest = json.loads(parent.read_bytes())
            assert manifest["profile"] == row["id"]
            assert manifest["files"]["base-metadata.json"]["sha256"] == member["sha256"]
            assert manifest["files"]["rootfs-template.tar.gz"] == row["declared_rootfs_template"]
            assert hashlib.sha256(Path(member["path"]).read_bytes()).hexdigest() == member["sha256"]
