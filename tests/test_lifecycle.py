import asyncio

import pytest

from ancify_sbm import ConnectionStatus, EventType, Message, AuthStatus
from tests.conftest import successful_auth_handler, reject_all_auth_handler


pytestmark = pytest.mark.asyncio


async def test_client_connects_authenticates_and_exchanges_request(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    handled = asyncio.Event()

    def on_connected(client):
        async def ping_handler(m: Message):
            handled.set()
            return Message.from_reply(m, {"pong": True})
        client.on("ping", ping_handler, is_responding=True)

    server.on_client_connected(on_connected)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    assert await client.authenticate_async("user", "secret", scope="client") is True
    assert client.auth_status == AuthStatus.AUTHENTICATED

    reply = await client.send_request_async(Message("ping"))
    assert reply.as_typeless() == {"pong": True}
    await asyncio.wait_for(handled.wait(), timeout=1.0)


async def test_authenticate_returns_false_on_rejected_credentials(server_factory, client_factory):
    server = await server_factory(auth_handler=reject_all_auth_handler())
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    assert await client.authenticate_async("user", "wrong") is False
    assert client.auth_status == AuthStatus.FAILED


async def test_server_drops_anonymous_messages_when_disallowed(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler(), disallow_anonymous=True)
    invoked = asyncio.Event()

    def on_connected(client):
        async def handler(_m):
            invoked.set()
            return None
        client.on("restricted", handler, is_responding=False)

    server.on_client_connected(on_connected)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.send_async(Message("restricted"))
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(invoked.wait(), timeout=0.3)


async def test_disallow_anonymous_still_permits_auth_message(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler(), disallow_anonymous=True)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    assert await client.authenticate_async("user", "secret") is True


async def test_disconnect_event_fires_on_client_dispose(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    disconnected = asyncio.Event()

    def on_connected(client_socket):
        client_socket.on_event(
            EventType.CONNECTION_STATUS_CHANGED,
            lambda args: disconnected.set() if args.status == ConnectionStatus.DISCONNECTED else None,
        )

    server.on_client_connected(on_connected)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")
    await asyncio.sleep(0.05)
    client.dispose()
    await asyncio.wait_for(disconnected.wait(), timeout=2.0)


async def test_dispose_is_idempotent(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")
    client.dispose()
    client.dispose()
