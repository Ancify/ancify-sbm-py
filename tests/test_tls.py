import asyncio

import pytest

from ancify_sbm import (
    AuthContext,
    ClientSocket,
    Message,
    ServerSocket,
    SslConfig,
    TcpTransport,
)
from tests.conftest import make_self_signed_cert


pytestmark = pytest.mark.asyncio


async def test_tls_roundtrip_end_to_end():
    certfile, keyfile, hostname = make_self_signed_cert()
    server_ssl = SslConfig(ssl_enabled=True, certfile=certfile, keyfile=keyfile)

    async def auth_handler(id_: str, key: str, scope: str) -> AuthContext:
        if id_ == "user" and key == "secret":
            return AuthContext.succeeded(user_id=id_, scope=scope)
        return AuthContext(success=False, is_connection_allowed=True)

    server = ServerSocket("127.0.0.1", 0, ssl_config=server_ssl, auth_handler=auth_handler)
    server.health_check_interval = 0.05
    await server.start_async()

    def on_connected(client):
        async def handler(m: Message):
            return Message.from_reply(m, {"ok": True, "in": m.as_typeless()})
        client.on("over-tls", handler, is_responding=True)
    server.on_client_connected(on_connected)

    client_ssl = SslConfig(
        ssl_enabled=True,
        reject_unauthorized=False,
        server_hostname=hostname,
    )
    transport = TcpTransport.client("127.0.0.1", server.actual_port, client_ssl)
    client = ClientSocket(transport)
    try:
        await client.connect_async()
        assert await client.authenticate_async("user", "secret") is True
        reply = await client.send_request_async(Message("over-tls", {"x": 1}))
        assert reply.as_typeless()["ok"] is True
        assert reply.as_typeless()["in"] == {"x": 1}
    finally:
        client.dispose()
        await server.stop_async()
