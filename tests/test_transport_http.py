from __future__ import annotations

import asyncio

from dcent_toolbox.transport import http as http_transport


class _FakeAsyncClient:
    instances: list["_FakeAsyncClient"] = []

    def __init__(self, **_kwargs):
        self.is_closed = False
        self.loop = asyncio.get_running_loop()
        _FakeAsyncClient.instances.append(self)


def test_shared_http_client_is_not_reused_across_asyncio_run_loops(monkeypatch):
    """CLI commands use multiple asyncio.run phases in one process.

    A shared httpx.AsyncClient is bound to the event loop that created it. Reusing
    it from a later asyncio.run loop raises "Event loop is closed" on live CLI
    commands, so the singleton must be loop-scoped.
    """

    monkeypatch.setattr(http_transport.httpx, "AsyncClient", _FakeAsyncClient)
    monkeypatch.setattr(http_transport, "_shared_client", None)
    monkeypatch.setattr(http_transport, "_shared_client_loop", None)
    monkeypatch.setattr(http_transport, "_shared_client_lock", None)
    monkeypatch.setattr(http_transport, "_shared_client_lock_loop", None)
    _FakeAsyncClient.instances = []

    first = asyncio.run(http_transport._get_shared_client())
    second = asyncio.run(http_transport._get_shared_client())

    assert first is not second
    assert len(_FakeAsyncClient.instances) == 2
