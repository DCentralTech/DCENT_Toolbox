# SPDX-License-Identifier: GPL-3.0-only
"""Custodian's offline test. Requires pyOpenSSL and authorization for ephemeral test identities.

HTTPX/AnyIO perform the real client handshake and issue HTTP/1.1 requests. The peer
holds generated fixture identities in process memory. No listener, DNS or key file.
"""
from datetime import datetime, timedelta, timezone

import anyio
import h11
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from httpcore._backends.anyio import AnyIOBackend, AnyIOStream
from OpenSSL import SSL

from dcent_toolbox.backends.avalon_web import sdk_post


def server_identity(ca=False, issuer=None):
    handle = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nano.invalid")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject)
            .issuer_name(issuer[1].subject if issuer else subject)
            .public_key(handle.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(handle.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                (issuer[0] if issuer else handle).public_key()), critical=False)
            .sign(issuer[0] if issuer else handle, hashes.SHA256()))
    return handle, cert


class MemoryPeer(anyio.abc.ByteStream):
    """Drive the server's OpenSSL memory BIO and count only decrypted HTTP requests."""
    def __init__(self, identity, *, deny, seen):
        context = SSL.Context(SSL.TLS_SERVER_METHOD)
        context.use_certificate(identity[1])
        context.use_privatekey(identity[0])
        self.tls = SSL.Connection(context, None)
        self.tls.set_accept_state()
        self.http = h11.Connection(h11.SERVER)
        self.ready = False
        self.pending = None
        self.seen = seen
        self.deny = deny

    async def receive(self, max_bytes=65536):
        try:
            return self.tls.bio_read(max_bytes)
        except SSL.WantReadError:
            raise anyio.EndOfStream from None

    async def send(self, item):
        self.tls.bio_write(item)
        if not self.ready:
            try:
                self.tls.do_handshake()
            except SSL.WantReadError:
                return
            self.ready = True
        try:
            data = self.tls.recv(65536)
        except (SSL.WantReadError, SSL.ZeroReturnError):
            return
        self.http.receive_data(data)
        while True:
            event = self.http.next_event()
            if event is h11.NEED_DATA or event is h11.PAUSED:
                return
            if isinstance(event, h11.Request):
                self.pending = event.target
                self.seen.append(event.target)
            if isinstance(event, h11.EndOfMessage):
                token = self.pending == b"/api/v1/token"
                status = 401 if self.deny and token else 200
                body = b'{"Token":[{"Token":"synthetic"}]}' if token else b'{"STATUS":[{"STATUS":"S"}]}'
                # Force HTTPX to authenticate a fresh TLS connection for the mutation.
                response = h11.Response(status_code=status, headers=[
                    (b"Content-Type", b"application/json"), (b"Content-Length", str(len(body)).encode()),
                    (b"Connection", b"close")])
                self.tls.sendall(self.http.send(response) + self.http.send(h11.Data(data=body)) +
                                 self.http.send(h11.EndOfMessage()))
                return

    async def send_eof(self):
        return

    async def aclose(self):
        return


@pytest.fixture(scope="module")
def peers():
    ca = server_identity(ca=True)
    return {"ca": ca, "leaf": server_identity(), "sibling": server_identity(issuer=ca),
            "other": server_identity()}


@pytest.mark.asyncio
@pytest.mark.parametrize("pin,servers,deny,expected", [
    ("leaf", ("leaf", "leaf"), False, [1, 1]),
    ("ca", ("ca", "ca"), False, [1, 1]),
    ("ca", ("sibling",), False, [0]),
    ("ca", ("other",), False, [0]),
    ("ca", ("ca", "sibling"), False, [1, 0]),
    ("ca", ("ca",), True, [1]),
    ("malformed", (), False, []),
])
async def test_pinned_issuing_connections(peers, pin, servers, deny, expected, monkeypatch, tmp_path):
    public = tmp_path / "device.crt"
    public.write_bytes(peers[pin][1].public_bytes(serialization.Encoding.PEM) if pin in peers else b"invalid")
    monkeypatch.setenv("DCENT_AVALON_SDK_CERT", str(public))
    connections = []

    async def connect(backend, host, port, **kwargs):
        assert (host, port) == ("nano.invalid", 8443)
        identity = peers[servers[len(connections)]]
        observed = []
        connections.append(observed)
        return AnyIOStream(MemoryPeer(identity, deny=deny, seen=observed))

    monkeypatch.setattr(AnyIOBackend, "connect_tcp", connect)
    result = await sdk_post("nano.invalid", "set-pools", ("synthetic", "fixture"), {})
    assert [len(events) for events in connections] == expected
    observed = [request for requests in connections for request in requests]
    assert observed == [b"/api/v1/token", b"/api/v1/set-pools"][:sum(expected)]
    assert result.ok == (expected == [1, 1])
    assert result.auth_denied == deny
