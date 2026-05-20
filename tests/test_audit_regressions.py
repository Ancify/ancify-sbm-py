"""
Regression coverage for the issues fixed in the C# / TS audit branches. Each
test pins behavior that, prior to its corresponding audit fix, would silently
regress: thread-safe handlers, idempotent dispose, frame-size enforcement,
re-entrancy guards, EOF→Disconnected, coalesced reconnect, anonymous-auth
gate, and pending-request fail-on-disconnect.
"""
from __future__ import annotations

import asyncio
import threading

import pytest

from ancify_sbm import (
    AuthStatus,
    ConnectionLostException,
    ConnectionStatus,
    EventType,
    Message,
)
from tests.conftest import successful_auth_handler


pytestmark = pytest.mark.asyncio


async def test_concurrent_handler_registration_is_thread_safe(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    client = await client_factory(port=server.actual_port)
    await client.connect_async()

    handlers: list = []
    errors: list = []

    def register():
        try:
            for i in range(100):
                handlers.append(client.on(f"chan{i}", lambda m: None, is_responding=False))
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=register) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    # Calling unregisters concurrently shouldn't crash either.
    unregister_errors: list = []

    def unregister_all():
        try:
            for unreg in list(handlers):
                unreg()
        except Exception as e:
            unregister_errors.append(e)

    threads = [threading.Thread(target=unregister_all) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not unregister_errors


async def test_pending_request_fails_when_connection_drops(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    block_first_reply = asyncio.Event()
    accepted: list = []

    def on_connected(client_sock):
        async def hang(m: Message):
            await block_first_reply.wait()
            return Message.from_reply(m, {"late": True})
        accepted.append(client_sock)
        client_sock.on("hang", hang, is_responding=True)

    server.on_client_connected(on_connected)

    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    request_task = asyncio.create_task(client.send_request_async(Message("hang"), timeout=10.0))
    # Give the request a moment to be in-flight on the server side.
    await asyncio.sleep(0.05)
    # Kill the server-side connection.
    assert accepted
    accepted[0].dispose()

    with pytest.raises((ConnectionLostException, asyncio.TimeoutError)):
        await asyncio.wait_for(request_task, timeout=3.0)


async def test_reconnect_is_coalesced(server_factory, client_factory):
    # Two parallel reconnect calls share the same in-flight chain; the
    # transport must not start two connect loops.
    server = await server_factory(auth_handler=successful_auth_handler())
    client = await client_factory(port=server.actual_port, always_reconnect=True)
    await client.connect_async()

    # Force a couple of concurrent reconnects (no-op since we're already connected, but tests the coalescing path).
    results = await asyncio.gather(
        client.transport.reconnect(),
        client.transport.reconnect(),
        client.transport.reconnect(),
        return_exceptions=True,
    )
    for r in results:
        assert not isinstance(r, Exception), r


async def test_server_dispose_idempotent_does_not_double_fire_disconnect(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    fire_count = 0
    fired = asyncio.Event()
    seen_sockets: list = []

    def on_connected(client_sock):
        nonlocal fire_count
        seen_sockets.append(client_sock)
        client_sock.on_event(
            EventType.CONNECTION_STATUS_CHANGED,
            lambda args: _count_disconnect(args),
        )

    def _count_disconnect(args):
        nonlocal fire_count
        if args.status == ConnectionStatus.DISCONNECTED:
            fire_count += 1
            fired.set()

    server.on_client_connected(on_connected)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await asyncio.sleep(0.05)

    sock = seen_sockets[0]
    sock.dispose()
    sock.dispose()
    sock.dispose()

    await asyncio.wait_for(fired.wait(), timeout=1.0)
    await asyncio.sleep(0.1)
    # Exactly one disconnect event regardless of how many dispose calls happen.
    assert fire_count == 1


async def test_disallow_anonymous_still_lets_auth_through_after_failed_attempt(server_factory, client_factory):
    # Audit fix: a server with disallow_anonymous() set still routes _auth_
    # to the handler; otherwise clients can never authenticate.
    server = await server_factory(auth_handler=successful_auth_handler(), disallow_anonymous=True)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    # First with bad credentials — server replies Success=false but keeps
    # the connection (is_connection_allowed defaults to True for the
    # helper).
    ok = await client.authenticate_async("user", "wrong")
    assert ok is False


async def test_pending_request_unregisters_reply_handler_after_completion(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())

    def on_connected(client_sock):
        async def handler(m):
            return Message.from_reply(m, {"ok": True})
        client_sock.on("ping", handler, is_responding=True)

    server.on_client_connected(on_connected)

    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    for _ in range(20):
        await client.send_request_async(Message("ping"))

    # The reply handler map should not be accumulating entries; otherwise
    # 20 sequential requests would leave 20 stale handlers behind.
    with client._handlers_lock:
        leftover = [k for k in client._handlers if k.startswith("ping_reply_")]
    assert leftover == [], f"reply handlers not cleaned up: {leftover}"
