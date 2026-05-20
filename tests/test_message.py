import msgpack
import pytest

from ancify_sbm import Message
from ancify_sbm.model.message import EMPTY_GUID, new_guid


def test_message_construction_defaults():
    m = Message("chan")
    assert m.channel == "chan"
    assert m.data is None
    assert m.target_id is None
    assert m.reply_to is None
    assert m.sender_id == EMPTY_GUID
    assert isinstance(m.message_id, str) and len(m.message_id) == 36


def test_message_reply_channel_uses_source_message_id():
    src = Message("ping", {"a": 1})
    src.sender_id = new_guid()
    reply = Message.from_reply(src, {"ok": True})
    assert reply.channel == f"ping_reply_{src.message_id}"
    assert reply.reply_to == src.message_id
    assert reply.target_id == src.sender_id


def test_message_wire_roundtrip_preserves_all_fields():
    m = Message("chan", {"x": 1})
    m.reply_to = new_guid()
    m.target_id = new_guid()
    m.sender_id = new_guid()
    encoded = msgpack.packb(m.to_wire(), use_bin_type=True)
    decoded = msgpack.unpackb(encoded, raw=False, strict_map_key=False)
    out = Message.from_wire(decoded)
    assert out.channel == m.channel
    assert out.data == m.data
    assert out.reply_to == m.reply_to
    assert out.message_id == m.message_id
    assert out.sender_id == m.sender_id
    assert out.target_id == m.target_id


def test_message_from_wire_rejects_short_arrays():
    with pytest.raises(ValueError):
        Message.from_wire(["chan", None, None])


def test_sender_is_server_detects_empty_guid():
    m = Message("chan")
    assert m.sender_is_server()
    m.sender_id = new_guid()
    assert not m.sender_is_server()
