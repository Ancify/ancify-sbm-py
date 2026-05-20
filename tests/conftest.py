from __future__ import annotations

import asyncio
import logging
import os
from typing import AsyncIterator, Optional

import pytest
import pytest_asyncio

from ancify_sbm import (
    AuthContext,
    ClientSocket,
    ServerSocket,
    SslConfig,
    TcpTransport,
)


logging.getLogger("ancify_sbm").setLevel(logging.WARNING)


@pytest_asyncio.fixture
async def server_factory() -> AsyncIterator:
    """Yield a factory that builds + starts a ServerSocket bound to an ephemeral port."""
    servers: list[ServerSocket] = []

    async def make(
        auth_handler=None,
        ssl_config: Optional[SslConfig] = None,
        disallow_anonymous: bool = False,
        health_interval: float = 0.05,
    ) -> ServerSocket:
        server = ServerSocket("127.0.0.1", 0, ssl_config=ssl_config, auth_handler=auth_handler)
        server.health_check_interval = health_interval
        if disallow_anonymous:
            server.disallow_anonymous()
        await server.start_async()
        servers.append(server)
        return server

    yield make

    for server in servers:
        try:
            await server.stop_async()
        except Exception:
            pass


@pytest_asyncio.fixture
async def client_factory():
    """Yield a factory that builds + connects a ClientSocket to a host/port."""
    clients: list[ClientSocket] = []

    async def make(
        host: str = "127.0.0.1",
        port: int = 0,
        ssl_config: Optional[SslConfig] = None,
        always_reconnect: bool = False,
    ) -> ClientSocket:
        transport = TcpTransport.client(host, port, ssl_config or SslConfig())
        transport.always_reconnect = always_reconnect
        client = ClientSocket(transport)
        clients.append(client)
        return client

    yield make

    for client in clients:
        try:
            client.dispose()
        except Exception:
            pass


def successful_auth_handler(expected_id: str = "user", expected_key: str = "secret"):
    async def handler(id_: str, key: str, scope: str) -> AuthContext:
        if id_ == expected_id and key == expected_key:
            return AuthContext.succeeded(user_id=id_, scope=scope)
        return AuthContext(success=False, is_connection_allowed=True)
    return handler


def reject_all_auth_handler():
    async def handler(id_: str, key: str, scope: str) -> AuthContext:
        # is_connection_allowed=True keeps the socket open so the reply
        # (Success=false) reaches the client. is_connection_allowed=False
        # forces server-side close, matching the C# / TS contract.
        return AuthContext(success=False, is_connection_allowed=True)
    return handler


def make_self_signed_cert() -> tuple[str, str, str]:
    """
    Return (certfile_path, keyfile_path, hostname) for an ephemeral self-signed
    cert. Files are written under the system temp dir and cleaned up implicitly.
    """
    import datetime
    import ipaddress
    import tempfile

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow() - datetime.timedelta(minutes=1))
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    certdir = tempfile.mkdtemp(prefix="sbm_tls_")
    certfile = os.path.join(certdir, "cert.pem")
    keyfile = os.path.join(certdir, "key.pem")
    with open(certfile, "wb") as f:
        f.write(cert_pem)
    with open(keyfile, "wb") as f:
        f.write(key_pem)
    return certfile, keyfile, "localhost"
