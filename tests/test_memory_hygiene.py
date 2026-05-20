import asyncio

import pytest

from ancify_sbm import Message
from tests.conftest import successful_auth_handler


pytestmark = pytest.mark.asyncio


async def test_repeated_connect_dispose_does_not_leak_handlers(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())

    def on_connected(c):
        async def echo(m):
            return Message.from_reply(m, {})
        c.on("ping", echo, is_responding=True)

    server.on_client_connected(on_connected)

    for _ in range(20):
        client = await client_factory(port=server.actual_port)
        await client.connect_async()
        await client.authenticate_async("user", "secret")
        await client.send_request_async(Message("ping"))
        client.dispose()

    # Every client we used got disposed; the server-side client map should
    # reflect that (the heartbeat loop also dispatches dispose on dead clients).
    deadline = asyncio.get_event_loop().time() + 2.0
    while server.client_count > 0 and asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(0.05)
    assert server.client_count == 0


async def test_unregister_drops_handler(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    invoked = asyncio.Event()

    def on_connected(c):
        async def h(_m):
            invoked.set()
            return None
        unregister = c.on("once", h, is_responding=False)
        c.on("kill", lambda _m: unregister() or None, is_responding=False)

    server.on_client_connected(on_connected)

    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    await client.send_async(Message("once"))
    await asyncio.wait_for(invoked.wait(), timeout=1.0)

    # Drop the handler from the server side, then fire again — should not invoke.
    invoked.clear()
    await client.send_async(Message("kill"))
    await asyncio.sleep(0.05)
    await client.send_async(Message("once"))
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(invoked.wait(), timeout=0.3)
