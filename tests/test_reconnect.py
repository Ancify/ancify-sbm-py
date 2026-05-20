import asyncio

import pytest

from ancify_sbm import (
    AuthStatus,
    ConnectionStatus,
    EventType,
    Message,
    ServerSocket,
)
from tests.conftest import successful_auth_handler


pytestmark = pytest.mark.asyncio


async def test_client_recovers_when_server_restarts_with_always_reconnect(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    port = server.actual_port

    states: list[ConnectionStatus] = []
    state_changed = asyncio.Event()

    client = await client_factory(port=port, always_reconnect=True)
    client.on_event(
        EventType.CONNECTION_STATUS_CHANGED,
        lambda args: (states.append(args.status), state_changed.set()),
    )
    await client.connect_async()
    await client.authenticate_async("user", "secret")
    assert client.auth_status == AuthStatus.AUTHENTICATED

    # Tear down the server and bring it back on the same port.
    await server.stop_async()

    # Wait for the client to observe Disconnected.
    deadline = asyncio.get_event_loop().time() + 2.0
    while ConnectionStatus.DISCONNECTED not in states and asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(0.02)
    assert ConnectionStatus.DISCONNECTED in states

    new_server = ServerSocket("127.0.0.1", port, auth_handler=successful_auth_handler())
    new_server.health_check_interval = 0.05
    await new_server.start_async()
    try:
        # Wait until the transport reconnects.
        deadline = asyncio.get_event_loop().time() + 5.0
        while ConnectionStatus.RECONNECTED not in states and asyncio.get_event_loop().time() < deadline:
            await asyncio.sleep(0.05)
        assert ConnectionStatus.RECONNECTED in states

        # auth_status falls back to FAILED/None — caller must re-auth. This is
        # the documented reauth-on-reconnect contract.
        await client.authenticate_async("user", "secret")
        assert client.auth_status == AuthStatus.AUTHENTICATED
    finally:
        await new_server.stop_async()


async def test_disconnect_without_always_reconnect_does_not_loop(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    client = await client_factory(port=server.actual_port, always_reconnect=False)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    await server.stop_async()
    # Sufficient time for the client to discover the loss; without
    # always_reconnect, transport stays disposed (no spinning reconnect loop).
    await asyncio.sleep(0.3)
    # No exception, no hang.
    client.dispose()


async def test_connect_failure_to_unreachable_port_raises():
    from ancify_sbm import ClientSocket, SslConfig, TcpTransport

    # Use 1 as the port — guaranteed not to be a listener.
    transport = TcpTransport.client("127.0.0.1", 1, SslConfig())
    client = ClientSocket(transport)
    try:
        # Single retry with no backoff to keep the test within the 30s budget.
        with pytest.raises(RuntimeError):
            await transport.connect_async(max_retries=1, delay_seconds=0.01)
    finally:
        client.dispose()
