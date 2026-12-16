# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import json
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import bm1396_sd_media, current_native_release, native_sd_ext2_reviews as reviews


@pytest.mark.parametrize("bad", (
    b'{"schema":"wrong","targets":{}}',
    b'{"schema":"dcentos.native-sd-ext2-reviews/v1","targets":{"am1-s9":{}}}',
    b'{"schema":"dcentos.native-sd-ext2-reviews/v1","targets":{},"targets":{}}',
    b'{"schema":"dcentos.native-sd-ext2-reviews/v1","targets":{"am1-s9se":{"x":"y"}}}',
))
def test_malformed_catalog_cannot_supply_a_review(bad):
    with pytest.raises(ValueError):
        reviews.parse_catalog(bad)


@pytest.mark.parametrize("reader,target,other", (
    (current_native_release, "am1-s9se", "am1-s9k"),
    (bm1396_sd_media, "am2-t17e", "am2-s17e"),
))
def test_both_readers_require_the_exact_catalog_root_and_actual_supervisor(tmp_path, monkeypatch, reader, target, other):
    body = b"reviewed supervisor"
    pin = hashlib.sha256(body).hexdigest()
    artifact = {"bytes": reviews.ROOT_BYTES, "sha256": "5" * 64}
    directory = tmp_path / "data"
    directory.mkdir()
    (directory / reviews.RESOURCE).write_text(json.dumps({"schema": reviews.SCHEMA,
        "targets": {target: {artifact["sha256"]: pin}}}))
    monkeypatch.setattr(reviews, "files", lambda _package: tmp_path)
    reviews._packaged_catalog.cache_clear()
    try:
        root = SimpleNamespace(read=lambda name: body)
        selected = reader.bundled_daemon_selection(root, target, root_artifact=artifact)
        assert selected["immutable_root"]["sha256"] == artifact["sha256"]
        assert selected["supervisor"]["sha256"] == pin
        assert reader.bundled_daemon_selection(root, other, root_artifact=artifact) is None
        assert reader.bundled_daemon_selection(root, target, root_artifact={**artifact, "bytes": 1}) is None
        root.read = lambda name: b"different supervisor"
        assert reader.bundled_daemon_selection(root, target, root_artifact=artifact) is None
    finally:
        reviews._packaged_catalog.cache_clear()
