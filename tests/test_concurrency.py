import asyncio

import pytest

from ancify_sbm import Message
from tests.conftest import successful_auth_handler


pytestmark = pytest.mark.asyncio


async def test_many_concurrent_requests_correlate_correctly(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())

    def on_connected(client_sock):
        async def echo(m: Message):
            return Message.from_reply(m, m.as_typeless())
        client_sock.on("echo", echo, is_responding=True)

    server.on_client_connected(on_connected)

    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    n = 200
    tasks = [client.send_request_async(Message("echo", {"i": i})) for i in range(n)]
    replies = await asyncio.gather(*tasks)

    # Each reply must carry back the payload that was originally sent —
    # mis-correlated replies would produce mismatched indices.
    seen = sorted(r.as_typeless()["i"] for r in replies)
    assert seen == list(range(n))


async def test_broadcast_reaches_all_clients(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    delivered = [asyncio.Event() for _ in range(3)]
    clients = []
    for i in range(3):
        client = await client_factory(port=server.actual_port)
        clients.append(client)
        await client.connect_async()
        await client.authenticate_async("user", "secret")
        idx = i
        client.on("announce", lambda _m, _idx=idx: delivered[_idx].set(), is_responding=False)

    # Wait for the server to register all three.
    deadline = asyncio.get_event_loop().time() + 1.0
    while server.client_count < 3 and asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(0.02)
    assert server.client_count == 3

    await server.broadcast_async(Message("announce", {"hello": True}))
    await asyncio.wait_for(asyncio.gather(*(d.wait() for d in delivered)), timeout=2.0)
