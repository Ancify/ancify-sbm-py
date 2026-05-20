from __future__ import annotations

import logging
from typing import Optional

from ..model.message import Message
from ..shared.sbm_socket import AuthStatus, SbmSocket

logger = logging.getLogger("ancify_sbm.client")


class ClientSocket(SbmSocket):
    """
    Outbound SBM client. Owns the transport's connect + auth handshake. Status
    probes from the server are answered with ``Success: true`` so the server's
    liveness loop succeeds while the client is still alive.

    Reconnect-without-reauth contract: transport-level reconnect re-establishes
    the socket only. Auth credentials are NOT retained — callers using
    ``always_reconnect=True`` must subscribe to ``ConnectionStatus.RECONNECTED``
    and call ``authenticate_async`` again. The C# and TS ports document the
    same behavior; the symmetry is intentional.
    """

    def __init__(self, transport) -> None:
        super().__init__(transport)
        self.start_receiving()
        self._setup_handlers()

    def _setup_handlers(self) -> None:
        def status_handler(message: Message) -> Message:
            return Message.from_reply(message, {"Success": True})

        self.on("__$status", status_handler, is_responding=True)

    async def connect_async(self) -> None:
        await self._transport.connect_async()

    async def authenticate_async(
        self, id: str, key: str, scope: Optional[str] = None
    ) -> bool:
        # Mirror TS port: omit Scope when not provided so msgpack doesn't encode
        # a `nil` entry that downstream handlers must distinguish from "missing".
        payload: dict = {"Id": id, "Key": key}
        if scope is not None:
            payload["Scope"] = scope

        self._auth_status = AuthStatus.AUTHENTICATING
        message = Message("_auth_", payload)
        try:
            response = await self.send_request_async(message)
        except Exception:
            self._auth_status = AuthStatus.FAILED
            raise

        success = False
        try:
            data = response.as_typeless()
            success = bool(data.get("Success", False))
        except Exception:
            # Malformed reply: treat as failure rather than throwing out of a
            # bool-returning method.
            success = False

        self._auth_status = AuthStatus.AUTHENTICATED if success else AuthStatus.FAILED
        if success:
            try:
                self._transport.on_authenticated()
            except Exception:
                logger.debug("on_authenticated raised", exc_info=True)
        return success

    async def send_async(self, message: Message) -> None:
        message.sender_id = self._client_id
        await super().send_async(message)

    async def send_request_async(self, request: Message, timeout: float = 15.0) -> Message:
        request.sender_id = self._client_id
        return await super().send_request_async(request, timeout=timeout)
