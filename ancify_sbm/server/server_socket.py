from __future__ import annotations

import asyncio
import inspect
import logging
import threading
import uuid
from typing import Awaitable, Callable, Optional, Union

from ..model.auth_context import AuthContext
from ..model.message import Message
from ..shared.sbm_socket import SbmSocketConfig
from ..transport.tcp_transport import SslConfig, TcpTransport
from .connected_client_socket import ConnectedClientSocket

logger = logging.getLogger("ancify_sbm.server")

AuthHandler = Callable[[str, str, str], Union[Awaitable[AuthContext], AuthContext]]
ClientListener = Callable[["ConnectedClientSocket"], Union[Awaitable[None], None]]


class ServerSocket:
    """
    TCP listener that accepts SBM clients. The accept loop is async and the
    per-client setup (TLS handshake) runs in its own task so a slow or
    malicious client cannot stall accept of other connections.
    """

    DEFAULT_HEALTH_CHECK_INTERVAL = 5.0

    def __init__(
        self,
        host: str,
        port: int,
        ssl_config: Optional[SslConfig] = None,
        auth_handler: Optional[AuthHandler] = None,
    ) -> None:
        self._host = host
        self._port = port
        self._ssl_config = ssl_config or SslConfig()
        self._auth_handler = auth_handler
        self._clients: dict[str, ConnectedClientSocket] = {}
        self._clients_lock = threading.RLock()
        self._on_connected: list[ClientListener] = []
        self._on_disconnected: list[ClientListener] = []
        self._listeners_lock = threading.RLock()

        self._server: Optional[asyncio.base_events.Server] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._health_task: Optional[asyncio.Task] = None
        self._stopped = False
        self._anonymous_disallowed = False
        self.health_check_interval: float = self.DEFAULT_HEALTH_CHECK_INTERVAL
        self.server_config: SbmSocketConfig = SbmSocketConfig()

    @property
    def auth_handler(self) -> Optional[AuthHandler]:
        return self._auth_handler

    @property
    def client_count(self) -> int:
        with self._clients_lock:
            return len(self._clients)

    @property
    def anonymous_disallowed(self) -> bool:
        return self._anonymous_disallowed

    def disallow_anonymous(self) -> None:
        self._anonymous_disallowed = True

    def on_client_connected(self, listener: ClientListener) -> Callable[[], None]:
        with self._listeners_lock:
            self._on_connected.append(listener)

        def remove() -> None:
            with self._listeners_lock:
                try:
                    self._on_connected.remove(listener)
                except ValueError:
                    pass
        return remove

    def on_client_disconnected_listener(self, listener: ClientListener) -> Callable[[], None]:
        with self._listeners_lock:
            self._on_disconnected.append(listener)

        def remove() -> None:
            with self._listeners_lock:
                try:
                    self._on_disconnected.remove(listener)
                except ValueError:
                    pass
        return remove

    @property
    def actual_port(self) -> int:
        if self._server is None:
            return self._port
        sockets = self._server.sockets
        if not sockets:
            return self._port
        return sockets[0].getsockname()[1]

    async def start_async(self) -> None:
        if self._server is not None:
            return
        self._stopped = False
        self._stop_event = asyncio.Event()

        if self._ssl_config.ssl_enabled:
            ssl_ctx = self._ssl_config.build_server_context()
        else:
            ssl_ctx = None

        self._server = await asyncio.start_server(
            self._handle_accept,
            host=self._host,
            port=self._port,
            ssl=ssl_ctx,
        )

        self._health_task = asyncio.create_task(self._health_check_loop(), name="sbm-server-health")

    async def stop_async(self) -> None:
        self._stopped = True
        if self._stop_event is not None:
            self._stop_event.set()
        if self._health_task is not None and not self._health_task.done():
            self._health_task.cancel()
            try:
                await self._health_task
            except (asyncio.CancelledError, Exception):
                pass
            self._health_task = None

        # Dispose clients before awaiting server.wait_closed(); their open
        # connections would otherwise block the listener from finalizing.
        with self._clients_lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for client in clients:
            try:
                client.dispose()
            except Exception:
                pass

        if self._server is not None:
            self._server.close()
            try:
                # Cap the wait so a stuck connection counter can't hang the loop.
                await asyncio.wait_for(self._server.wait_closed(), timeout=1.0)
            except (asyncio.TimeoutError, Exception):
                pass
            self._server = None

    async def _handle_accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # The TLS handshake has already happened by the time asyncio invokes
        # this callback (when ssl= is passed to start_server). For non-TLS
        # configurations we proceed directly. Either way we own the per-client
        # task lifetime.
        try:
            transport = TcpTransport.server_accepted(reader, writer, self._ssl_config)
            client_socket = ConnectedClientSocket(transport, self)
            client_socket.client_id = str(uuid.uuid4())
            client_socket.disallow_anonymous = self._anonymous_disallowed
            client_socket.config = self.server_config
            with self._clients_lock:
                self._clients[client_socket.client_id] = client_socket
            self._fire_connected(client_socket)
        except Exception as exc:
            logger.exception("Failed to set up incoming client: %s", exc)
            try:
                writer.close()
            except Exception:
                pass

    def _fire_connected(self, client: ConnectedClientSocket) -> None:
        with self._listeners_lock:
            listeners = list(self._on_connected)
        for listener in listeners:
            try:
                result = listener(client)
                if inspect.isawaitable(result):
                    asyncio.ensure_future(result)
            except Exception:
                logger.exception("client_connected listener raised")

    def on_client_disconnected(self, client: ConnectedClientSocket) -> None:
        with self._listeners_lock:
            listeners = list(self._on_disconnected)
        for listener in listeners:
            try:
                result = listener(client)
                if inspect.isawaitable(result):
                    asyncio.ensure_future(result)
            except Exception:
                logger.exception("client_disconnected listener raised")

    def remove_client(self, client_id: str) -> None:
        with self._clients_lock:
            self._clients.pop(client_id, None)

    async def broadcast_async(self, message: Message) -> None:
        with self._clients_lock:
            clients = list(self._clients.values())
        await asyncio.gather(
            *(client.send_async(message) for client in clients),
            return_exceptions=True,
        )

    async def send_to_client_async(self, client_id: str, message: Message) -> None:
        with self._clients_lock:
            client = self._clients.get(client_id)
        if client is None:
            raise RuntimeError(f"Client {client_id} not connected.")
        await client.send_async(message)

    def get_clients(self) -> tuple[ConnectedClientSocket, ...]:
        with self._clients_lock:
            return tuple(self._clients.values())

    async def _health_check_loop(self) -> None:
        try:
            while not self._stopped:
                with self._clients_lock:
                    clients = list(self._clients.values())
                if clients:
                    await asyncio.gather(
                        *(client.check_connection_status() for client in clients),
                        return_exceptions=True,
                    )
                try:
                    await asyncio.sleep(self.health_check_interval)
                except asyncio.CancelledError:
                    return
        except asyncio.CancelledError:
            return
        except Exception as exc:
            logger.exception("Health check loop crashed: %s", exc)
