"""Guarded update producer selection against the six existing packaging contracts."""
import json
from pathlib import Path

import pytest


def test_all_six_guarded_writers_declared_in_artifact_registry(monkeypatch):
    proj = Path(__file__).resolve().parents[2] / "dcentos"
    monkeypatch.syspath_prepend(str(proj / "scripts"))
    import release_producer
    registry = json.loads((proj / "docs/architecture/artifact_producers.json").read_text())
    guarded = [r for r in registry["producers"] if r["install_contract"] == "guarded_am2_self_update"]
    assert len(guarded) == 6
    assert {r["board_target"] for r in guarded} == {
        "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19pro", "am2-s19j",
    }
    assert len({r["artifact_filename"] for r in guarded}) == 6
    assert len({r["build_target"] for r in guarded}) == 6
    with pytest.raises(release_producer.ProducerError):
        release_producer.get_producer("am2-s19a-ota")


def test_all_six_guarded_writers_have_distinct_ota_products(monkeypatch):
    proj = Path(__file__).resolve().parents[2] / "dcentos"
    monkeypatch.syspath_prepend(str(proj / "scripts"))
    import release_producer
    if "am2-s19jpro-loki" not in release_producer._table():
        pytest.skip("cross-lane trust release_producer.py guarded OTA/Loki entries pending integration")
    registry = json.loads((proj / "docs/architecture/artifact_producers.json").read_text())
    guarded = [r for r in registry["producers"] if r["install_contract"] == "guarded_am2_self_update"]
    assert len(guarded) == 6
    stems = set()
    for declared in guarded:
        board = declared["board_target"]
        if board == "am2-s19j":
            product = release_producer.get_producer("am2-s19jpro-loki")
            card = release_producer.get_producer("am2-s19j-sd")
        else:
            product = release_producer.get_producer(board + "-ota")
            card = release_producer.get_producer(board)
        assert product.board_target == card.board_target == board
        assert product.build_target == declared["build_target"]
        assert product.primary_artifact == declared["artifact_filename"]
        assert product.install_route == "self_update_only"
        assert product.artifact_kind == "sysupgrade-tar"
        assert card.artifact_kind == "native-sd-image"
        assert product.release_stem != card.release_stem
        stems.add(product.release_stem)
    assert len(stems) == 6
    with pytest.raises(release_producer.ProducerError):
        release_producer.get_producer("am2-s19a-ota")


@pytest.mark.parametrize("change", [
    "none", "missing-row", "extra-row", "wrong-digest", "production", "wrong-board",
    "wrong-version", "duplicated-manifest", "duplicated-field", "schema-bool", "foreign-member", "symlink-member",
])
def test_guarded_maturity_reads_each_exact_package(tmp_path, monkeypatch, change):
    import hashlib
    import io
    import tarfile
    project = Path(__file__).resolve().parents[2] / "dcentos"
    monkeypatch.syspath_prepend(str(project / "emu-twin/track-b/b2"))
    from ota_maturity import check_matrix

    registry = json.loads((project / "docs/architecture/artifact_producers.json").read_bytes())
    index = {}
    for row in registry["producers"]:
        if row["install_contract"] != "guarded_am2_self_update":
            continue
        board = row["board_target"]
        manifest = dict(schema=1, manifest_profile="dcentos.sysupgrade-authority/v1",
                        product="DCENT_OS", package_type="sysupgrade", board=board,
                        board_target=board, installable=True, status="release",
                        version="0.11.0", artifact_maturity="experimental")
        mutations = {"production": {"artifact_maturity": "production"},
                     "wrong-board": {"board": "am2-s19j"},
                     "wrong-version": {"version": "0.10.9"}, "schema-bool": {"schema": True}}
        selected = board == "am2-t17plus"
        if selected:
            manifest.update(mutations.get(change, {}))
        raw = json.dumps(manifest).encode()
        if selected and change == "duplicated-field":
            raw = raw[:-1] + b', "artifact_maturity":"experimental"}'
        path = tmp_path / row["artifact_filename"]
        with tarfile.open(path, "w") as archive:
            names = [f"sysupgrade-{board}/MANIFEST.json"]
            if selected and change == "duplicated-manifest":
                names.append(names[0])
            if selected and change == "foreign-member":
                names[0] = "sysupgrade-am2-s19j/MANIFEST.json"
            for name in names:
                member = tarfile.TarInfo(name)
                member.size = len(raw)
                if selected and change == "symlink-member":
                    member.type = tarfile.SYMTYPE
                    member.linkname = "../MANIFEST.json"
                    member.size = 0
                archive.addfile(member, io.BytesIO(raw))
        index[board] = hashlib.sha256(path.read_bytes()).hexdigest()
    if change == "missing-row":
        del index["am2-t17plus"]
    if change == "extra-row":
        index["am2-s19a"] = index["am2-t17plus"]
    if change == "wrong-digest":
        index["am2-t17plus"] = index["am2-t17"]
    if change == "none":
        result = check_matrix(index, tmp_path)
        assert len(result) == 6
        assert result == {b: {"sha256": digest, "artifact_maturity": "experimental"}
                          for b, digest in index.items()}
    else:
        with pytest.raises(ValueError):
            check_matrix(index, tmp_path)
