"""
Regression coverage for the SBM-PY-specific fixes applied during SDK Phase 2
prep (project_amds_sdk findings #1 and #2). The C#/TS ports still carry both
issues; SBM-PY closed them because it's a greenfield port and the SDK lives
downstream.
"""
from __future__ import annotations

import asyncio

import pytest

from ancify_sbm import AuthContext, ClientSocket, ServerSocket, SslConfig, TcpTransport


pytestmark = pytest.mark.asyncio


async def test_auth_reject_with_connection_disallowed_still_delivers_typed_reply(server_factory, client_factory):
    # SDK finding #2: closing the transport before the Success=false reply
    # ships made every "connection disallowed" rejection look like a bare
    # drop on the client side. With the fix, the typed reply arrives first
    # and authenticate_async returns False cleanly.
    async def reject_with_close(id_: str, key: str, scope: str) -> AuthContext:
        return AuthContext(success=False, is_connection_allowed=False)

    server = await server_factory(auth_handler=reject_with_close)
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    ok = await client.authenticate_async("user", "wrong")
    assert ok is False


async def test_transport_reconnect_uses_configured_backoff_initial(server_factory):
    # SDK finding #1: reconnect backoff used to be hardcoded. The transport
    # now exposes reconnect_backoff_initial / _max / _max_attempts so the SDK
    # can honour AmdsConfig.reconnect_*. This test pins the property surface;
    # behavioural reconnect tests already live in test_reconnect.py.
    transport = TcpTransport.client("127.0.0.1", 1, SslConfig())
    transport.reconnect_backoff_initial = 0.25
    transport.reconnect_backoff_max = 5.0
    transport.reconnect_max_attempts = 7
    assert transport.reconnect_backoff_initial == 0.25
    assert transport.reconnect_backoff_max == 5.0
    assert transport.reconnect_max_attempts == 7
    transport.close()


async def test_transport_reconnect_backoff_defaults_match_legacy_hardcoded_values():
    # The defaults are what the C#/TS ports have hardcoded. Any change here
    # would silently shift SPEC §12 reconnect semantics for callers that
    # don't override them — keep this test brittle on purpose.
    transport = TcpTransport.client("127.0.0.1", 1, SslConfig())
    assert transport.reconnect_backoff_initial == 0.1
    assert transport.reconnect_backoff_max == 60.0
    assert transport.reconnect_max_attempts is None
    transport.close()
