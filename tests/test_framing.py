import asyncio
import struct

import msgpack
import pytest

from ancify_sbm import Message, MAX_FRAME_BYTES
from tests.conftest import successful_auth_handler


pytestmark = pytest.mark.asyncio


async def test_oversize_outgoing_frame_is_rejected(server_factory, client_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    client = await client_factory(port=server.actual_port)
    await client.connect_async()
    await client.authenticate_async("user", "secret")

    huge_payload = "x" * (MAX_FRAME_BYTES + 1)
    with pytest.raises(RuntimeError, match="exceeds max_frame_size"):
        await client.send_async(Message("huge", {"data": huge_payload}))


async def test_incoming_oversize_length_prefix_terminates_connection(server_factory):
    # Drive a raw socket against the server: shove an oversize prefix and watch
    # the server tear down the connection instead of allocating the payload.
    server = await server_factory(auth_handler=successful_auth_handler())
    reader, writer = await asyncio.open_connection("127.0.0.1", server.actual_port)
    try:
        # Send a length prefix of MAX+1 (no payload follows).
        writer.write(struct.pack("<I", MAX_FRAME_BYTES + 1))
        await writer.drain()

        # The server should close the connection cleanly. We hit EOF when
        # the server-side receive loop bails out.
        result = await asyncio.wait_for(reader.read(64), timeout=2.0)
        assert result == b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_zero_length_frame_is_rejected(server_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    reader, writer = await asyncio.open_connection("127.0.0.1", server.actual_port)
    try:
        writer.write(struct.pack("<I", 0))
        await writer.drain()
        result = await asyncio.wait_for(reader.read(64), timeout=2.0)
        assert result == b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_corrupted_frame_payload_terminates_connection(server_factory):
    server = await server_factory(auth_handler=successful_auth_handler())
    reader, writer = await asyncio.open_connection("127.0.0.1", server.actual_port)
    try:
        # Garbage bytes that are not valid msgpack of a 6-element array.
        garbage = b"\xff\xff\xff\xff\xff"
        writer.write(struct.pack("<I", len(garbage)))
        writer.write(garbage)
        await writer.drain()
        result = await asyncio.wait_for(reader.read(64), timeout=2.0)
        assert result == b""
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def test_wire_format_is_six_element_msgpack_array(server_factory):
    # Confirm the on-wire layout matches the C# / TS contract end-to-end.
    server = await server_factory(auth_handler=successful_auth_handler())
    received_bytes: list[bytes] = []

    # Tap the server-side reader by hooking into the accept callback.
    reader_pipe = asyncio.Event()
    captured: dict = {}

    def on_connected(client):
        async def echo(m: Message):
            captured["msg"] = m
            reader_pipe.set()
            return None
        client.on("inspect", echo, is_responding=False)

    server.on_client_connected(on_connected)

    reader, writer = await asyncio.open_connection("127.0.0.1", server.actual_port)
    try:
        m = Message("inspect", {"k": "v"})
        wire = m.to_wire()
        encoded = msgpack.packb(wire, use_bin_type=True)
        writer.write(struct.pack("<I", len(encoded)))
        writer.write(encoded)
        await writer.drain()

        await asyncio.wait_for(reader_pipe.wait(), timeout=2.0)
        seen = captured["msg"]
        assert seen.channel == "inspect"
        assert seen.as_typeless() == {"k": "v"}
        assert seen.message_id == m.message_id
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
