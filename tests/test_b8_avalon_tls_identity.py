# SPDX-License-Identifier: GPL-3.0-only
"""Unit boundary for exact-leaf checking on HTTPX's AnyIO SSLObject connection."""
from pathlib import Path
import ssl

import pytest

from dcent_toolbox.backends.avalon_web import _sdk_tls_context, is_sdk_nano3s_version
from dcent_toolbox.simulators.profiles import default_profile


@pytest.fixture(scope="module")
def public_ca():
    # Debian/Ubuntu's public CA store. Read a certificate only (never a system key).
    return Path("/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt").read_text()


def test_reject_malformed_pin(public_ca):
    for text in ["unparseable", public_ca + public_ca]:
        with pytest.raises((ValueError, ssl.SSLError)):
            _sdk_tls_context(text)


def test_exact_peer_on_every_completed_handshake(public_ca, monkeypatch):
    context = _sdk_tls_context(public_ca)
    assert context.verify_mode == ssl.CERT_REQUIRED
    expected = ssl.PEM_cert_to_DER_cert(public_ca.strip())
    assert context.get_ca_certs(binary_form=True) == [expected]
    observed = []
    peers = {}
    # Model only the lower TLS handshake result. Each connection supplies its own DER.
    monkeypatch.setattr(ssl.SSLObject, "do_handshake", lambda stream: observed.append(stream))
    monkeypatch.setattr(ssl.SSLObject, "getpeercert", lambda stream, binary_form: peers[stream] if binary_form else None)
    for der in (expected, expected[:-1], expected):
        stream = context.wrap_bio(ssl.MemoryBIO(), ssl.MemoryBIO(), server_hostname="nano.invalid")
        peers[stream] = der
        if der == expected:
            stream.do_handshake()
        else:
            with pytest.raises(ssl.SSLCertVerificationError):
                stream.do_handshake()
    assert len(set(observed)) == 3


def test_crossed_stock_identities_cannot_select_nano3s_sdk():
    sdk = {"MODEL": "Nano3s", "HWTYPE": "N_MM1v1_X1", "SWTYPE": "MM319",
           "AvalonMiner": "1.1.2", "FWVERSION": "fixture", "UPAPI": "2"}
    assert is_sdk_nano3s_version(sdk)
    models = (("avalon-mini3", "Avalon Mini3", "Mini3", "Avalon Mini 3"),
              ("avalon-q-k230", "Avalon Q", "Q", "Avalon Q"))
    for board, prod, model, display in models:
        profile = default_profile(board)
        version = profile.version_reply()["VERSION"][0]
        assert (version["PROD"], version["MODEL"], profile.model) == (prod, model, display)
        assert not is_sdk_nano3s_version(version)
        assert not is_sdk_nano3s_version({**sdk, "HWTYPE": version["HWTYPE"]})
        assert not is_sdk_nano3s_version({**sdk, "MODEL": version["MODEL"]})
