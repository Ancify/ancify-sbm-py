import asyncio

import pytest

from ancify_sbm import Message
from tests.conftest import successful_auth_handler


pytestmark = pytest.mark.asyncio


async def test_send_request_async_times_out_when_no_reply(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())

    def on_connected(c):
        async def hang(_m):
            await asyncio.sleep(5.0)
            return None
        c.on("hang", hang, is_responding=False)

    server.on_client_connected(on_connected)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    with pytest.raises(asyncio.TimeoutError):
        await client.send_request_async(Message("hang"), timeout=0.2)


async def test_send_request_cancellation_unregisters_reply_handler(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())

    def on_connected(c):
        async def hang(_m):
            await asyncio.sleep(5.0)
            return None
        c.on("hang", hang, is_responding=False)

    server.on_client_connected(on_connected)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    task = asyncio.create_task(client.send_request_async(Message("hang"), timeout=5.0))
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    with client._handlers_lock:
        leftover = [k for k in client._handlers if k.startswith("hang_reply_")]
    assert leftover == []


async def test_subscribe_before_connect_observes_disconnected(server_factory, client_factory):
    """
    Regression for the mid-handshake disconnect race: callers must be able
    to subscribe to status events BEFORE calling connect_async() and still
    observe a later Disconnected. The C# port's MidHandshakeDisconnect test
    failure motivated this guarantee.
    """
    from ancify_sbm import ConnectionStatus, EventType

    server = await server_factory(auth_handler=successful_auth_handler())
    events: list = []
    client = await client_factory(port=server.actual_port)
    client.on_event(EventType.CONNECTION_STATUS_CHANGED, lambda args: events.append(args.status))
    await client.connect_async()
    await client.authenticate_async("user", "secret")
    client.dispose()
    await asyncio.sleep(0.1)
    assert ConnectionStatus.DISCONNECTED in events
