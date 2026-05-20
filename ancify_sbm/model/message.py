from __future__ import annotations

import uuid
from typing import Any, Optional


EMPTY_GUID = "00000000-0000-0000-0000-000000000000"


def new_guid() -> str:
    """Return a lowercase UUID4 string in the canonical D format used on the SBM wire."""
    return str(uuid.uuid4())


class Message:
    __slots__ = ("channel", "data", "reply_to", "message_id", "sender_id", "target_id")

    def __init__(
        self,
        channel: str,
        data: Any = None,
        target_id: Optional[str] = None,
        *,
        reply_to: Optional[str] = None,
        message_id: Optional[str] = None,
        sender_id: Optional[str] = None,
    ) -> None:
        self.channel = channel
        self.data = data
        self.reply_to = reply_to
        self.message_id = message_id if message_id is not None else new_guid()
        self.sender_id = sender_id if sender_id is not None else EMPTY_GUID
        self.target_id = target_id

    def as_typed(self, type_: type) -> Any:
        if self.data is None:
            return None
        if isinstance(self.data, type_):
            return self.data
        return type_(**self.data) if isinstance(self.data, dict) else self.data

    def as_typeless(self) -> dict:
        if self.data is None:
            return {}
        return self.data if isinstance(self.data, dict) else {}

    def sender_is_server(self) -> bool:
        return self.sender_id in ("", EMPTY_GUID)

    @staticmethod
    def from_reply(source: "Message", data: Any) -> "Message":
        reply = Message(
            f"{source.channel}_reply_{source.message_id}",
            data,
            target_id=source.sender_id,
        )
        reply.reply_to = source.message_id
        return reply

    def to_wire(self) -> list:
        return [
            self.channel,
            self.data,
            self.reply_to,
            self.message_id,
            self.sender_id,
            self.target_id,
        ]

    @staticmethod
    def from_wire(arr: list) -> "Message":
        if not isinstance(arr, (list, tuple)) or len(arr) < 6:
            raise ValueError(f"Invalid message format: expected 6-element array, got {arr!r}")
        return Message(
            channel=_to_str(arr[0]),
            data=arr[1],
            reply_to=_optional_str(arr[2]),
            message_id=_to_str(arr[3]) or new_guid(),
            sender_id=_to_str(arr[4]) or EMPTY_GUID,
            target_id=_optional_str(arr[5]),
        )

    def __repr__(self) -> str:
        return (
            f"Message(channel={self.channel!r}, message_id={self.message_id!r}, "
            f"sender_id={self.sender_id!r}, target_id={self.target_id!r}, "
            f"reply_to={self.reply_to!r})"
        )


def _to_str(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _optional_str(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)
