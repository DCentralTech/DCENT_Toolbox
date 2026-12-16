# SPDX-License-Identifier: GPL-3.0-only
from dataclasses import replace
from pathlib import Path
import json

import pytest

from dcent_toolbox.core import cv1835_release_candidate as package
from dcent_toolbox.core import cv1835_service_route as route
from dcent_toolbox.core import cv1835_stock_boot_inputs as stock
from tests.fixtures.cv1835_b5.service_elf import structural_aarch64
from dcent_toolbox.core import installer, preflight


ORIGIN = "vnish-anthillos-1.2.6"
J = "cv1835-s19jpro-bhb42601"
K = "cv1835-s19kpro-nopic-bhb56902"
PRODUCT = Path(__file__).resolve().parents[2] / "dcentos/scripts/cv1835_release"


def test_product_join_rejects_genuine_crosses():
    j = route.product_identity(J, ORIGIN)
    no_pic = route.product_identity("cv1835-s19jpro-nopic-bhb42603", ORIGIN)
    plus = route.product_identity("cv1835-s19jpro-plus-nopic-bhb42612", ORIGIN)
    k = route.product_identity(K, "awesome-1.2.6")
    jxp = route.product_identity("cv1835-s19jxp-bhb56804", ORIGIN)
    # Same parent retail/NoPIC, same subtype Pro/Pro+, same inner retail/Pro-A,
    # same BHB56XXX k/j-XP, and the literal dashed spelling in the Braiins donor.
    assert j.stock_parent_sha256 == no_pic.stock_parent_sha256
    assert j.controller == plus.controller and j.stock_parent_sha256 != plus.stock_parent_sha256
    assert j.stock_inner_sha256 == stock.S19J_PRO_A.merge.sha256
    assert k.controller == jxp.controller
    for expected, wrong in (
        (j, no_pic), (no_pic, plus), (k, jxp),
        (j, replace(j, stock_parent_sha256=stock.S19J_PRO_A.source_sha256)),
        (k, replace(k, selector="BHB56902-")),
        (j, replace(j, starting_firmware="awesome-1.2.6")),
        (j, replace(j, board_target="cv1835-s19jpro")),
    ):
        route.require_matching_identity(expected, expected)
        with pytest.raises(ValueError, match="differ"):
            route.require_matching_identity(expected, wrong)
    inconsistent = replace(j, selector=no_pic.selector)
    with pytest.raises(ValueError, match="differs from product"):
        route.require_matching_identity(inconsistent, inconsistent)
    assert route.explicit_cv_target("cv1835-s19jpro-unknown") == ""
    assert route.explicit_cv_target("cv1835-s19kpro-nopic-bhb56902-dash") != K


def test_normal_planner_preserves_exact_target():
    for name in ("cv1835-s19jpro-nopic", "cv1835-s19jxp", J, K):
        state = preflight.MinerState(soc="cv1835", hwid=name)
        assert preflight.detect_board_target(state) == name
        assert installer._canonical_board_target(name) == name
    assert installer._canonical_board_target("cv1835-s19j-typo") == "unknown"


def test_product_prepare_and_defaults():
    identity = route.product_identity(J, ORIGIN)
    defaults = (PRODUCT / "defaults.toml").read_bytes()
    daemon = structural_aarch64()
    payload = package.ServicePayload(identity,"lab-preview",daemon,(PRODUCT / "entry").read_bytes(),defaults)
    proof = json.loads(payload.manifest())
    assert proof["identity"]["selector"] == "BHB42601"
    assert proof["members"][package.DAEMON]["bytes"] == len(daemon)
    assert payload.manifest() == payload.manifest()
    assert json.loads(replace(payload,channel="experimental").manifest())["channel"] == "experimental"
    for bad in (replace(payload,channel="beta"), replace(payload,daemon=daemon[:100]),
                replace(payload,defaults=defaults.replace(b'enabled = true',b'enabled = false',1)),
                replace(payload,defaults=defaults.replace(b'url = ""',b'url = "factory"')),
                replace(payload,defaults=defaults.replace(b'sv1',b'auto')),
                replace(payload,defaults=defaults.replace(b'fan_max_pwm = 30',b'fan_max_pwm = 31'))):
        with pytest.raises(ValueError):
            bad.manifest()
    with pytest.raises(ValueError, match="signature rejected"):
        payload.pack(b"\0"*64,bytes(range(32)))
    with pytest.raises(ValueError, match="compiled trust mismatch"):
        payload.pack(b"\0"*64,b"\xff"*32)


class ModelSupervisor:
    """Ordinary files model the two services and an independent rail observer."""

    def __init__(self, root):
        self.root = root
        self.events = []
        self.cut_ok = True
        self.crash_at = None
        self.service = root / "selected"
        self.config = root / "config"
        self.service.write_bytes(b"prior service")
        self.config.write_bytes(b"prior configuration")
        self.power = False
        self.fenced = False

    def _manifest_digest(self, a, b):
        import hashlib
        return hashlib.sha256(hashlib.sha256(a).digest() + hashlib.sha256(b).digest()).hexdigest()

    def before_image(self):
        self.prior = (self.service.read_bytes(), self.config.read_bytes())
        return self._manifest_digest(*self.prior)

    def stop_previous(self, before):
        assert self.restored_digest() == before
        self.events.append("take")

    def stage(self, payload, package_digest):
        self.events.append("stage")
        self.service.write_text(package_digest)
        if self.crash_at == "stage":
            raise SystemExit("simulated process loss")

    def activate(self, package_digest):
        assert not self.fenced
        self.events.append("activate")
        self.power = True
        if self.crash_at == "activate":
            raise SystemExit("simulated process loss")
        if self.crash_at == "failure":
            raise RuntimeError("start failed")

    def running_digest(self):
        return self.service.read_text()

    def fence_and_confirm_off(self, package_digest):
        self.fenced = True
        self.events.append("fence")
        if self.power:
            self.events.append("cut")
            if not self.cut_ok:
                return False
            self.power = False
        self.events.append("off-readback")
        return True

    def restore(self, before):
        assert self.fenced and not self.power
        self.events.append("restore")
        self.service.write_bytes(self.prior[0])
        self.config.write_bytes(self.prior[1])

    def restored_digest(self):
        return self._manifest_digest(self.service.read_bytes(), self.config.read_bytes())

    def release(self, before):
        assert self.restored_digest() == before
        self.events.append("release")


def test_session_journal_survives_start_failure_retry_and_supervisor_reentry(tmp_path):
    from dcent_toolbox.core.cv1835_service_trial import ServiceTrial
    for case in ("success", "stage", "activate", "failure"):
        directory = tmp_path / case
        directory.mkdir(mode=0o700)
        supervisor = ModelSupervisor(directory)
        trial = ServiceTrial(directory, supervisor)
        digest = "2" * 64
        supervisor.crash_at = case
        if case == "success":
            assert trial._install_verified(None, digest) == "active"
            assert ServiceTrial(directory, supervisor)._install_verified(None, digest) == "active"
            assert supervisor.events.count("activate") == 1
        else:
            supervisor.cut_ok = False
            with pytest.raises(RuntimeError if case == "failure" else SystemExit):
                trial._install_verified(None, digest)
        restarted = ServiceTrial(directory, supervisor)
        if case in ("activate", "failure"):
            with pytest.raises(RuntimeError, match="unconfirmed"):
                restarted._install_verified(None, digest)
            with pytest.raises(RuntimeError, match="unconfirmed"):
                ServiceTrial(directory, supervisor).rollback()
            assert supervisor.events.count("activate") == 1
            assert "restore" not in supervisor.events and "release" not in supervisor.events
        supervisor.cut_ok = True
        assert restarted.rollback() == "restored"
        assert restarted._install_verified(None, digest) == "restored"
        assert supervisor.events[-3:] == ["off-readback", "restore", "release"]
        assert supervisor.service.read_bytes() == b"prior service"
        assert supervisor.config.read_bytes() == b"prior configuration"
        if case == "stage":
            assert "activate" not in supervisor.events and "cut" not in supervisor.events
        else:
            assert "cut" in supervisor.events


def test_versioned_files_and_persisted_session_config(tmp_path):
    from dcent_toolbox.core.cv1835_service_files import VerifiedFiles

    directory = tmp_path / "versions"
    data = tmp_path / "session-data"
    directory.mkdir(mode=0o700)
    data.mkdir(mode=0o700)
    payload = package.ServicePayload(route.product_identity(J, ORIGIN), "lab-preview",
                                     structural_aarch64(), (PRODUCT / "entry").read_bytes(),
                                     (PRODUCT / "defaults.toml").read_bytes())
    # Exercise only the post-verification filesystem seam.
    files = VerifiedFiles(payload, "3" * 64, bytes(64))
    installed = files.stage(directory)
    assert installed == files.stage(directory)
    assert (installed / package.DAEMON).read_bytes() == payload.daemon
    assert (installed / package.MANIFEST).read_bytes() == payload.manifest()
    assert (installed / package.SIGNATURE).read_bytes() == files.signature
    files.seed_config(data)
    assert (data / "dcentrald.toml").read_bytes() == payload.defaults
    saved = b'[pool]\nurl = "stratum+tcp://pool.invalid:3333"\n'
    (data / "dcentrald.toml").write_bytes(saved)
    files.seed_config(data)
    assert (data / "dcentrald.toml").read_bytes() == saved
    assert (installed / package.DEFAULTS).read_bytes() == payload.defaults
    from dcent_toolbox.core.cv1835_service_files import PreviousPool, PoolSource
    ambiguous = tmp_path / "ambiguous"
    ambiguous.mkdir(mode=0o700)
    prior = PreviousPool(PoolSource.AMBIGUOUS, "stratum+tcp://unknown.invalid:3333", "synthetic")
    assert files.seed_config(ambiguous, prior) == "confirm-pool-in-setup"
    assert (ambiguous / "dcentrald.toml").read_bytes() == payload.defaults
    assert files.seed_config(data, prior) == "session-config-exists"
    assert (data / "dcentrald.toml").read_bytes() == saved
    (installed / package.DAEMON).write_bytes(bytes(len(payload.daemon)))
    with pytest.raises(ValueError, match="staged bytes"):
        files.stage(directory)


def test_upgrade_only_migrates_attributed_valid_owner_pool():
    from dcent_toolbox.core.cv1835_service_files import PreviousPool, PoolSource

    template = (PRODUCT / "defaults.toml").read_bytes()
    endpoint = "stratum+tcp://pool.invalid:3333"
    for source in (PoolSource.EMPTY, PoolSource.FACTORY, PoolSource.SAMPLE):
        assert PreviousPool(source, endpoint, "synthetic").initial_config(template) == template
    assert PreviousPool(PoolSource.OWNER, endpoint, "").initial_config(template) == template
    with pytest.raises(ValueError, match="confirm"):
        PreviousPool(PoolSource.AMBIGUOUS, endpoint, "synthetic").initial_config(template)
    with pytest.raises(ValueError, match="setup"):
        PreviousPool(PoolSource.OWNER, "http://pool.invalid", "synthetic").initial_config(template)
    import sys
    if sys.version_info >= (3, 11):
        import tomllib
    else:
        import tomli as tomllib
    migrated = PreviousPool(PoolSource.OWNER, endpoint, "synthetic").initial_config(template)
    result = tomllib.loads(migrated.decode())
    assert result.pop("pool") == {"url": endpoint, "worker": "synthetic", "protocol": "sv1"}
    expected = tomllib.loads(template.decode())
    del expected["pool"]
    assert result == expected


def test_lost_active_ownership_readback_latches_cut(tmp_path, monkeypatch):
    from dcent_toolbox.core.cv1835_service_trial import ServiceTrial

    session = tmp_path / "session"
    session.mkdir(mode=0o700)
    supervisor = ModelSupervisor(session)
    trial = ServiceTrial(session, supervisor)
    token = "a" * 64
    assert trial._install_verified(None, token) == "active"

    def lost_observation():
        raise OSError("unavailable owner observation")

    supervisor.cut_ok = False
    monkeypatch.setattr(supervisor, "running_digest", lost_observation)
    with pytest.raises(RuntimeError, match="cutoff unconfirmed"):
        ServiceTrial(session, supervisor)._install_verified(None, token)
    assert supervisor.events.count("activate") == 1
    assert supervisor.fenced and "release" not in supervisor.events
    supervisor.cut_ok = True
    assert trial.rollback() == "restored"
    assert supervisor.events[-3:] == ["off-readback", "restore", "release"]
