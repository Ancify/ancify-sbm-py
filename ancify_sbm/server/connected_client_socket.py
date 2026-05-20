from __future__ import annotations

import asyncio
import logging
import threading
from typing import TYPE_CHECKING, Optional

from ..model.auth_context import AuthContext
from ..model.connection_status import ConnectionStatus, ConnectionStatusEventArgs
from ..model.message import Message
from ..shared.sbm_socket import AuthStatus, SbmSocket

if TYPE_CHECKING:
    from .server_socket import ServerSocket

logger = logging.getLogger("ancify_sbm.server.client")


class ConnectedClientSocket(SbmSocket):
    """Server-side view of a connected client. Owns auth and the heartbeat probe."""

    MAX_FAULTS = 3

    def __init__(self, transport, server: "ServerSocket") -> None:
        super().__init__(transport)
        self._server = server
        self._context: AuthContext = AuthContext.failed()
        self._disallow_anonymous = False
        self._faults = 0
        self._client_dispose_lock = threading.Lock()
        self._client_disposed = False
        self.start_receiving()
        self._setup_auth_handlers()

    @property
    def context(self) -> AuthContext:
        return self._context

    @property
    def disallow_anonymous(self) -> bool:
        return self._disallow_anonymous

    @disallow_anonymous.setter
    def disallow_anonymous(self, value: bool) -> None:
        self._disallow_anonymous = value

    def _setup_auth_handlers(self) -> None:
        async def handle_auth(message: Message):
            self._auth_status = AuthStatus.AUTHENTICATING
            try:
                data = message.as_typeless()
                id_ = _try_get_string(data, "Id") or ""
                key_ = _try_get_string(data, "Key") or ""
                scope = _try_get_string(data, "Scope")
            except Exception:
                self._auth_status = AuthStatus.FAILED
                return Message.from_reply(message, {"Success": False})

            handler = self._server.auth_handler
            if handler is not None:
                try:
                    result = handler(id_, key_, scope or "")
                    if asyncio.iscoroutine(result):
                        result = await result
                    self._context = result
                    if not result.success:
                        self._auth_status = AuthStatus.FAILED
                        if not result.is_connection_allowed:
                            # Send the typed Success=false reply BEFORE closing.
                            # The C# and TS ports close first and then return the
                            # reply, which means the outer dispatcher tries to
                            # send on a disposed transport and the client sees a
                            # bare drop instead of a typed auth-rejected reply
                            # (SDK finding #2).
                            reply = Message.from_reply(message, {"Success": False})
                            reply.sender_id = self._client_id
                            try:
                                await self._transport.send_async(reply)
                            except Exception:
                                logger.debug(
                                    "Failed to send auth-reject reply before close",
                                    exc_info=True,
                                )
                            try:
                                self._transport.close()
                            except Exception:
                                pass
                            return None
                        return Message.from_reply(message, {"Success": False})
                except Exception:
                    logger.exception("Auth handler raised; rejecting client")
                    self._auth_status = AuthStatus.FAILED
                    return Message.from_reply(message, {"Success": False})

            self._auth_status = AuthStatus.AUTHENTICATED
            try:
                self._transport.on_authenticated()
            except Exception:
                pass
            return Message.from_reply(message, {"Success": True})

        self.on("_auth_", handle_auth, is_responding=True)

    async def _is_message_allowed_async(self, message: Message) -> bool:
        # Always allow _auth_ through the anonymous gate, otherwise a server
        # with disallow_anonymous set would refuse the very message clients
        # need to authenticate. Matches the C# / TS audit fixes.
        if self._disallow_anonymous and not self.is_authenticated() and message.channel != "_auth_":
            return False
        return await super()._is_message_allowed_async(message)

    async def _handle_message_async(self, message: Message) -> None:
        # The server always knows the senderId for messages from this client;
        # overwrite to prevent a malicious peer from spoofing a different id.
        message.sender_id = self._client_id
        await super()._handle_message_async(message)

    def _on_transport_status(self, args: ConnectionStatusEventArgs):
        super()._on_transport_status(args)
        if args.status == ConnectionStatus.DISCONNECTED:
            self.dispose()

    def dispose(self) -> None:
        # Idempotent — receive-loop exit AND heartbeat exhaustion AND explicit
        # server-side disconnect all converge here. Without the guard
        # client_disconnected would fire twice and listeners that track client
        # counts would double-decrement. Mirrors the C# audit fix.
        with self._client_dispose_lock:
            if self._client_disposed:
                return
            self._client_disposed = True
        super().dispose()
        try:
            self._server.remove_client(self._client_id)
        except Exception:
            pass
        try:
            self._server.on_client_disconnected(self)
        except Exception:
            pass

    async def check_connection_status(self) -> None:
        try:
            # 2s timeout: heartbeats should respond promptly. The previous
            # 15s default meant three consecutive missed heartbeats could
            # take 45+ seconds to flag a client as dead.
            await self.send_request_async(Message("__$status"), timeout=2.0)
            self._faults = 0
        except Exception:
            self._faults += 1
            if self._faults >= self.MAX_FAULTS:
                self._on_transport_status(ConnectionStatusEventArgs(ConnectionStatus.DISCONNECTED))


def _try_get_string(data: dict, key: str) -> Optional[str]:
    raw = data.get(key)
    if raw is None:
        return None
    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="replace")
    return str(raw)
