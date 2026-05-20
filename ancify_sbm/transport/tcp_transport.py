from __future__ import annotations

import asyncio
import inspect
import logging
import ssl as ssl_lib
import struct
import threading
from dataclasses import dataclass
from typing import AsyncIterator, Awaitable, Callable, Optional, Union

import msgpack

from ..model.connection_status import ConnectionStatus, ConnectionStatusEventArgs
from ..model.message import Message

logger = logging.getLogger("ancify_sbm.tcp")

MAX_FRAME_BYTES = 16 * 1024 * 1024


@dataclass
class SslConfig:
    """
    SSL/TLS configuration.

    For clients: set ``ssl_enabled=True`` to wrap the connection. Set
    ``reject_unauthorized=False`` to accept self-signed certificates (local dev only).
    For servers: in addition, provide ``certfile`` and ``keyfile`` to identify the server.
    """

    ssl_enabled: bool = False
    reject_unauthorized: bool = True
    certfile: Optional[str] = None
    keyfile: Optional[str] = None
    server_hostname: Optional[str] = None
    ca_file: Optional[str] = None

    def build_client_context(self) -> ssl_lib.SSLContext:
        ctx = ssl_lib.create_default_context(
            purpose=ssl_lib.Purpose.SERVER_AUTH,
            cafile=self.ca_file,
        )
        if not self.reject_unauthorized:
            ctx.check_hostname = False
            ctx.verify_mode = ssl_lib.CERT_NONE
        ctx.minimum_version = ssl_lib.TLSVersion.TLSv1_2
        return ctx

    def build_server_context(self) -> ssl_lib.SSLContext:
        if not self.certfile or not self.keyfile:
            raise RuntimeError("SSL enabled on server but certfile/keyfile not provided.")
        ctx = ssl_lib.create_default_context(purpose=ssl_lib.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(certfile=self.certfile, keyfile=self.keyfile)
        ctx.minimum_version = ssl_lib.TLSVersion.TLSv1_2
        # We never request client certs.
        ctx.verify_mode = ssl_lib.CERT_NONE
        return ctx


StatusListener = Callable[[ConnectionStatusEventArgs], Union[Awaitable[None], None]]


class TcpTransport:
    """
    asyncio-based TCP transport for SBM.

    Length-prefixed framing (4-byte little-endian uint32) wrapping a MessagePack
    array. Matches the C# / TS ports' wire format exactly.

    Wire-loss handling mirrors the C# audit fixes:
    - Length prefix sanity (reject negative or oversize values without buffer allocation).
    - Frame size enforced on both send and receive.
    - Disconnected event fires once per disconnect (re-entrancy guard).
    - Clean EOF treated as disconnect so AlwaysReconnect clients retry rather than silently quitting.
    - Reconnect coalesced; concurrent callers share the in-flight chain.
    - Dispose is idempotent and never blocks the event loop.
    - Server-accept lifecycle keeps the raw socket reachable for force-close on dispose.
    """

    def __init__(
        self,
        *,
        host: str,
        port: int,
        ssl_config: SslConfig,
        is_server: bool = False,
        server_reader: Optional[asyncio.StreamReader] = None,
        server_writer: Optional[asyncio.StreamWriter] = None,
    ) -> None:
        self._host = host
        self._port = port
        self._ssl_config = ssl_config
        self._is_server = is_server
        self._reader: Optional[asyncio.StreamReader] = server_reader
        self._writer: Optional[asyncio.StreamWriter] = server_writer
        self._write_lock = asyncio.Lock() if (server_reader is not None) else None
        # Defer creating asyncio primitives until inside a loop for client mode.
        self._connected_event = asyncio.Event() if (server_reader is not None) else None

        self.always_reconnect: bool = False
        self.max_connect_wait_time: float = 60.0
        self.max_frame_size: int = MAX_FRAME_BYTES
        self.read_timeout: float = 60.0
        # Transport-internal reconnect tuning. Defaults match the original
        # hardcoded values, so existing callers see no behavior change. The
        # AMDS SDK overrides these from AmdsConfig.reconnect_* to honour
        # SPEC §12 properly (the C#/TS ports leave them hardcoded — see
        # project_amds_sdk SBM finding #1).
        self.reconnect_backoff_initial: float = 0.1
        self.reconnect_backoff_max: float = 60.0
        self.reconnect_max_attempts: Optional[int] = None

        self._disposed = False
        self._dispose_lock = threading.Lock()
        self._reconnect_lock = threading.Lock()
        self._reconnecting_task: Optional[asyncio.Future] = None
        self._disconnect_signaled = False
        self._is_connected = (server_reader is not None)
        self._setting_up_ssl = False

        self._status_listeners: list[StatusListener] = []
        self._listeners_lock = threading.RLock()

    @classmethod
    def client(cls, host: str, port: int, ssl_config: Optional[SslConfig] = None) -> "TcpTransport":
        return cls(host=host, port=port, ssl_config=ssl_config or SslConfig(), is_server=False)

    @classmethod
    def server_accepted(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        ssl_config: SslConfig,
    ) -> "TcpTransport":
        peer = writer.get_extra_info("peername") or ("", 0)
        host = peer[0] if peer else ""
        port = peer[1] if peer and len(peer) > 1 else 0
        return cls(
            host=host,
            port=port,
            ssl_config=ssl_config,
            is_server=True,
            server_reader=reader,
            server_writer=writer,
        )

    # ---- listener wiring -----------------------------------------------------

    def add_status_listener(self, listener: StatusListener) -> None:
        with self._listeners_lock:
            self._status_listeners.append(listener)

    def remove_status_listener(self, listener: StatusListener) -> None:
        with self._listeners_lock:
            try:
                self._status_listeners.remove(listener)
            except ValueError:
                pass

    def _emit_status(self, status: ConnectionStatus) -> None:
        args = ConnectionStatusEventArgs(status)
        with self._listeners_lock:
            listeners = list(self._status_listeners)
        for listener in listeners:
            try:
                result = listener(args)
                if inspect.isawaitable(result):
                    loop = asyncio.get_event_loop()
                    if loop.is_running() and not loop.is_closed():
                        asyncio.ensure_future(result, loop=loop)
                    else:
                        try:
                            result.close()  # type: ignore[union-attr]
                        except Exception:
                            pass
            except Exception:
                logger.exception("Status listener raised")

    # ---- connect lifecycle ---------------------------------------------------

    async def connect_async(
        self, max_retries: int = 5, delay_seconds: float = 1.0, is_reconnect: bool = False
    ) -> None:
        if self._disposed:
            return
        if self._is_server:
            raise RuntimeError("connect_async() is for client transports only.")
        if self._write_lock is None:
            self._write_lock = asyncio.Lock()
        if self._connected_event is None:
            self._connected_event = asyncio.Event()

        self._is_connected = False
        self._connected_event.clear()
        self._disconnect_signaled = False

        self._emit_status(
            ConnectionStatus.RECONNECTING if is_reconnect else ConnectionStatus.CONNECTING
        )

        attempt = 0
        while attempt < max_retries:
            if self._disposed:
                return
            try:
                if self._ssl_config.ssl_enabled:
                    ctx = self._ssl_config.build_client_context()
                    reader, writer = await asyncio.open_connection(
                        host=self._host,
                        port=self._port,
                        ssl=ctx,
                        server_hostname=self._ssl_config.server_hostname or self._host,
                    )
                else:
                    reader, writer = await asyncio.open_connection(self._host, self._port)

                # Tear down any prior reader/writer before swapping in the new pair.
                self._close_writer(self._writer)
                self._reader = reader
                self._writer = writer
                self._is_connected = True
                self._connected_event.set()
                self._emit_status(
                    ConnectionStatus.RECONNECTED if is_reconnect else ConnectionStatus.CONNECTED
                )
                return
            except (OSError, asyncio.TimeoutError, ssl_lib.SSLError) as exc:
                attempt += 1
                logger.warning("Connect attempt %d failed: %s", attempt, exc)
                if attempt >= max_retries:
                    self._emit_status(ConnectionStatus.FAILED)
                    raise RuntimeError(
                        f"Failed to connect to {self._host}:{self._port} after {max_retries} attempts"
                    ) from exc
                wait = min(delay_seconds * (2 ** (attempt - 1)), self.max_connect_wait_time)
                await asyncio.sleep(wait)

    async def reconnect(self) -> None:
        if self._disposed or self._is_server:
            return
        # Coalesce concurrent reconnect attempts.
        with self._reconnect_lock:
            if self._reconnecting_task is not None and not self._reconnecting_task.done():
                task = self._reconnecting_task
                run_inline = False
            else:
                loop = asyncio.get_event_loop()
                task = loop.create_future()
                self._reconnecting_task = task
                run_inline = True

        if not run_inline:
            try:
                await task
            except BaseException:
                pass
            return

        try:
            await self.connect_async(
                max_retries=(self.reconnect_max_attempts if self.reconnect_max_attempts is not None else 2**31 - 1),
                delay_seconds=self.reconnect_backoff_initial,
                is_reconnect=True,
            )
            task.set_result(None)
        except BaseException as exc:
            if not task.done():
                task.set_exception(exc)
            raise
        finally:
            with self._reconnect_lock:
                if self._reconnecting_task is task:
                    self._reconnecting_task = None

    def on_authenticated(self) -> None:
        self._emit_status(ConnectionStatus.AUTHENTICATED)

    # ---- send ---------------------------------------------------------------

    async def send_async(self, message: Message) -> None:
        if self._disposed:
            raise RuntimeError("Transport is disposed.")
        wire = message.to_wire()
        try:
            data = msgpack.packb(wire, use_bin_type=True)
        except Exception as exc:
            raise RuntimeError(f"Failed to msgpack-encode message: {exc}") from exc

        if len(data) > self.max_frame_size:
            raise RuntimeError(
                f"Outgoing frame size {len(data)} exceeds max_frame_size ({self.max_frame_size})."
            )

        prefix = struct.pack("<I", len(data))

        writer = self._writer
        if writer is None:
            raise RuntimeError("Transport is not connected.")
        lock = self._write_lock
        if lock is None:
            self._write_lock = asyncio.Lock()
            lock = self._write_lock

        async with lock:
            writer = self._writer  # re-read inside the lock to pick up reconnects
            if writer is None:
                raise RuntimeError("Transport is not connected.")
            writer.write(prefix)
            writer.write(data)
            await writer.drain()

    # ---- receive ------------------------------------------------------------

    async def receive_async(self) -> AsyncIterator[Message]:
        """
        Read and yield framed messages until the transport is disposed.

        On clean EOF / mid-frame loss the loop either ends (server side or
        always_reconnect off) or transitions to reconnect (client side with
        always_reconnect on), then resumes once a new reader is attached.

        Pre-connect: the receive loop waits for the first connect to complete
        before reading. This lets ClientSocket call ``start_receiving()`` in
        its constructor (matching C#/TS parity) even though connect happens
        later — without this the loop would bail immediately.
        """
        if not self._is_server and self._connected_event is None:
            self._connected_event = asyncio.Event()

        while not self._disposed:
            reader = self._reader
            if reader is None:
                if self._is_server:
                    return
                # Client side: wait for the first connect (or a reconnect)
                # to attach a reader. If neither will ever happen (transport
                # disposed), the loop exits in the next iteration.
                if self._connected_event is None:
                    return
                try:
                    await asyncio.wait_for(self._connected_event.wait(), timeout=self.max_connect_wait_time)
                except asyncio.TimeoutError:
                    return
                # Re-check disposal after the wait.
                if self._disposed:
                    return
                continue

            length_prefix = await self._read_with_timeout(reader, 4, allow_eof=True)
            if length_prefix is None:
                # Terminal: EOF/mid-prefix loss / read error.
                if await self._handle_read_loss():
                    continue  # reconnected; restart loop with new reader
                return
            if len(length_prefix) < 4:
                logger.warning("Connection closed mid length-prefix (%d/4 bytes)", len(length_prefix))
                if await self._handle_read_loss():
                    continue
                return

            (length,) = struct.unpack("<I", length_prefix)
            if length == 0:
                logger.warning("Received zero-length frame; closing connection.")
                if await self._handle_read_loss():
                    continue
                return
            if length > self.max_frame_size:
                logger.error(
                    "Rejecting oversize frame length %d (max %d)", length, self.max_frame_size
                )
                if await self._handle_read_loss():
                    continue
                return

            payload = await self._read_with_timeout(reader, length, allow_eof=False)
            if payload is None or len(payload) < length:
                logger.warning(
                    "Connection closed mid-frame (%d/%d bytes); discarding",
                    0 if payload is None else len(payload),
                    length,
                )
                if await self._handle_read_loss():
                    continue
                return

            try:
                decoded = msgpack.unpackb(payload, raw=False, strict_map_key=False)
                message = Message.from_wire(decoded)
            except Exception as exc:
                logger.error("Failed to deserialize frame (%d bytes): %s", len(payload), exc)
                if await self._handle_read_loss():
                    continue
                return

            yield message

    async def _read_with_timeout(
        self, reader: asyncio.StreamReader, count: int, *, allow_eof: bool
    ) -> Optional[bytes]:
        """
        Read exactly ``count`` bytes from the stream within ``read_timeout``.

        Returns ``None`` if the read failed (cancel, eof, timeout, transport
        loss). The caller decides whether the failure is recoverable.
        """
        timeout = self.read_timeout if self.read_timeout > 0 else None
        try:
            if timeout is None:
                data = await reader.readexactly(count)
            else:
                data = await asyncio.wait_for(reader.readexactly(count), timeout=timeout)
            return data
        except asyncio.IncompleteReadError as exc:
            if allow_eof and len(exc.partial) == 0:
                return None
            return exc.partial or None
        except asyncio.TimeoutError:
            logger.warning("Frame read timed out after %ss", self.read_timeout)
            return None
        except asyncio.CancelledError:
            raise
        except (ConnectionError, OSError) as exc:
            logger.debug("Read failed: %s", exc)
            return None

    async def _handle_read_loss(self) -> bool:
        """
        Common path when a read fails. Signals Disconnected once and (if
        always_reconnect is set and we're a client) starts a reconnect.
        Returns True if a reconnect succeeded and the caller should resume reading.
        """
        if not self._disconnect_signaled:
            self._disconnect_signaled = True
            self._is_connected = False
            self._emit_status(ConnectionStatus.DISCONNECTED)
            self._close_writer(self._writer)
            self._writer = None
            self._reader = None

        if self._is_server or not self.always_reconnect or self._disposed:
            return False

        try:
            await self.reconnect()
        except Exception as exc:
            logger.error("Reconnect failed: %s", exc)
            return False
        return self._is_connected and self._reader is not None

    # ---- dispose ------------------------------------------------------------

    def close(self) -> None:
        with self._dispose_lock:
            if self._disposed:
                return
            self._disposed = True

        # Surface a final Disconnected so anyone waiting on pending requests
        # gives up cleanly.
        if not self._disconnect_signaled:
            self._disconnect_signaled = True
            self._emit_status(ConnectionStatus.DISCONNECTED)

        writer = self._writer
        self._writer = None
        self._reader = None
        self._is_connected = False
        self._close_writer(writer)

    @staticmethod
    def _close_writer(writer: Optional[asyncio.StreamWriter]) -> None:
        if writer is None:
            return
        try:
            if not writer.is_closing():
                writer.close()
        except Exception:
            pass

    @property
    def is_connected(self) -> bool:
        return self._is_connected and not self._disposed
