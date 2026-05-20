# ancify-sbm

Python port of the Ancify SBM (Socket-Based Messaging) library. Wire-compatible
with `Ancify.SBM` (C#) and `ancify-sbm-ts` (TypeScript). Provides client and
server sockets over a TCP transport, with optional TLS.

## Install

This repository is intended to be consumed as a git submodule by the AMDS SDK
Python project, or installed locally for tests:

```bash
pip install -e .[test]
```

## Quickstart

```python
import asyncio
from ancify_sbm import ClientSocket, TcpTransport, SslConfig, Message

async def main():
    transport = TcpTransport.client("127.0.0.1", 9931, SslConfig())
    client = ClientSocket(transport)
    await client.connect_async()
    await client.authenticate_async(id="user", key="secret", scope="client")
    reply = await client.send_request_async(Message("ping"))
    print(reply.data)
    client.dispose()

asyncio.run(main())
```

See `tests/` for usage of `ServerSocket` (the in-process fake-AMDS pattern).

## Wire protocol

- 4-byte little-endian length prefix.
- MessagePack-encoded `[channel, data, replyTo, messageId, senderId, targetId]`.
- Auth handshake on `_auth_` with `{Id, Key, Scope}` -> `{Success: bool}`.
- Heartbeat/status probe on `__$status`.
- Request/response correlation via `{channel}_reply_{messageId}` (GUID `D` format, lowercase).
- Max frame size: 16 MiB.
