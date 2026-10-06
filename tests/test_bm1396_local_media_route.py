# SPDX-License-Identifier: GPL-3.0-only
"""BM1396 local-media routing cannot promote a filename or adjacent key to trust."""
import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.core import guided_install as guided
from dcent_toolbox.cli.commands import sdcard


@pytest.mark.parametrize("target", ["am2-t17e", "am2-s17e"])
def test_local_bm1396_requires_explicit_release_trust_before_any_media_acceptance(tmp_path, target):
    artifact = tmp_path / (target + ".img")
    artifact.write_bytes(b"unsigned candidate")
    Path(str(artifact) + ".manifest.json").write_text(json.dumps({"board_target": target}))
    Path(str(artifact) + ".pub.pem").write_text("adjacent untrusted key")
    verdict = guided.compat_verdict_for_image(guided.resolve_image(str(artifact)))
    assert verdict.state == "refused"
    assert "explicitly trusted" in " ".join(verdict.reasons)
    assert "sdcard bm1396 inspect --board-target " + target in verdict.next_action


@pytest.mark.parametrize("target", ["am2-t17e", "am2-s17e"])
def test_native_reader_command_has_exact_target_and_required_trust_arguments(target):
    parser = argparse.ArgumentParser()
    # Use the real command registration; no model/validation facade.
    sub = parser.add_subparsers(dest="command")
    sdcard.register(sub)
    valid = ["sdcard", "bm1396", "inspect", "--board-target", target, "--image", "image.img",
             "--pubkey", "trusted.pem", "--version", "1.2.3"]
    args = parser.parse_args(valid)
    assert args.func is sdcard.run_bm1396
    assert args.channel == "beta"
    legacy_s17 = ["am2-s17" if value == target else value for value in valid]
    missing_key = valid[:7] + valid[9:]
    unsupported = valid + ["--channel", "unsupported"]
    for malformed in (legacy_s17, missing_key, valid[:-2], unsupported):
        with pytest.raises(SystemExit):
            parser.parse_args(malformed)
