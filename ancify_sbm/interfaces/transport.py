from __future__ import annotations

from typing import AsyncIterator, Awaitable, Callable, Protocol, runtime_checkable

from ..model.connection_status import ConnectionStatusEventArgs
from ..model.message import Message


@runtime_checkable
class Transport(Protocol):
    always_reconnect: bool
    max_connect_wait_time: float

    async def connect_async(
        self, max_retries: int = 5, delay_seconds: float = 1.0, is_reconnect: bool = False
    ) -> None: ...

    async def send_async(self, message: Message) -> None: ...

    async def reconnect(self) -> None: ...

    def receive_async(self) -> AsyncIterator[Message]: ...

    def on_authenticated(self) -> None: ...

    def close(self) -> None: ...

    def add_status_listener(self, listener: Callable[[ConnectionStatusEventArgs], Awaitable[None] | None]) -> None: ...

    def remove_status_listener(self, listener: Callable[[ConnectionStatusEventArgs], Awaitable[None] | None]) -> None: ...
