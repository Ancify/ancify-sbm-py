from __future__ import annotations

import asyncio
import inspect
import logging
import threading
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Optional, Union

from ..model.connection_status import ConnectionStatus, ConnectionStatusEventArgs
from ..model.message import EMPTY_GUID, Message

logger = logging.getLogger("ancify_sbm")


class AuthStatus(str, Enum):
    NONE = "None"
    ANONYMOUS = "Anonymous"
    AUTHENTICATING = "Authenticating"
    AUTHENTICATED = "Authenticated"
    FAILED = "Failed"


class EventType(str, Enum):
    CONNECTION_STATUS_CHANGED = "ConnectionStatusChanged"
    CLIENT_ID_RECEIVED = "ClientIdReceived"


HandlerFunc = Callable[[Message], Union[Awaitable[Optional[Message]], Optional[Message], Awaitable[None], None]]
EventHandlerFunc = Callable[[Any], Union[Awaitable[None], None]]


@dataclass
class Handler:
    func: HandlerFunc
    is_responding: bool = True


@dataclass
class SbmSocketConfig:
    """
    Configuration for an SBM socket instance.

    Why MaxFrameSize lives here instead of solely on the transport: the C# port
    moved this to SbmSocketConfig in the audit to keep frame policy near the
    application code that knows the limits. The Python transport still owns the
    actual enforcement, but reads the policy from this config.
    """

    error_handler: Optional[Callable[[Message, BaseException], Optional[Message]]] = None
    max_frame_size: int = 16 * 1024 * 1024
    read_timeout: float = 60.0


class ConnectionLostException(Exception):
    """Raised by send_request_async when the connection drops before a reply arrives."""


class SbmSocket:
    """
    Base class for client + server-side sockets. Owns handler registration,
    request/reply correlation, and connection-state event fan-out.
    """

    def __init__(self, transport) -> None:
        self._transport = transport
        # Thread-safe immutable snapshots: keep a lock around mutation, return
        # snapshots for iteration. Mirrors the C# audit's ConcurrentDictionary
        # of ImmutableList<Handler> approach.
        self._handlers_lock = threading.RLock()
        self._handlers: dict[str, tuple[Handler, ...]] = {}
        self._event_handlers_lock = threading.RLock()
        self._event_handlers: dict[EventType, tuple[EventHandlerFunc, ...]] = {}
        self._pending_lock = threading.Lock()
        self._pending_requests: dict[str, asyncio.Future] = {}
        self._auth_status: AuthStatus = AuthStatus.NONE
        self._client_id: str = EMPTY_GUID
        self._config = SbmSocketConfig()
        self._receive_task: Optional[asyncio.Task] = None
        self._disposed = False
        self._dispose_lock = threading.Lock()
        self._loop: Optional[asyncio.AbstractEventLoop] = None

        self._transport_listener = self._on_transport_status
        self._transport.add_status_listener(self._transport_listener)

    @property
    def config(self) -> SbmSocketConfig:
        return self._config

    @config.setter
    def config(self, value: SbmSocketConfig) -> None:
        self._config = value

    @property
    def transport(self):
        return self._transport

    @property
    def auth_status(self) -> AuthStatus:
        return self._auth_status

    @property
    def client_id(self) -> str:
        return self._client_id

    @client_id.setter
    def client_id(self, value: str) -> None:
        self._client_id = value

    def is_authenticated(self) -> bool:
        return self._auth_status == AuthStatus.AUTHENTICATED

    def authentication_guard(self) -> None:
        if not self.is_authenticated():
            raise PermissionError("Socket is not authenticated.")

    def _on_transport_status(self, args: ConnectionStatusEventArgs):
        if args.status in (ConnectionStatus.DISCONNECTED, ConnectionStatus.FAILED):
            self._fail_pending_requests(args.status)
        self._broadcast_event(EventType.CONNECTION_STATUS_CHANGED, args)
        return None

    def _broadcast_event(self, event: EventType, args: Any = None) -> None:
        with self._event_handlers_lock:
            handlers = self._event_handlers.get(event, ())
        for handler in handlers:
            try:
                result = handler(args)
                if inspect.isawaitable(result):
                    self._schedule_coro(result, label=f"event:{event.value}")
            except Exception as exc:
                logger.exception("Failed to broadcast event %s: %s", event.value, exc)

    def _schedule_coro(self, coro, *, label: str) -> None:
        loop = self._loop
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                logger.warning("No running event loop for %s; dropping awaitable", label)
                try:
                    coro.close()  # type: ignore[union-attr]
                except Exception:
                    pass
                return
        if loop.is_closed():
            try:
                coro.close()  # type: ignore[union-attr]
            except Exception:
                pass
            return
        try:
            if loop is asyncio.get_event_loop_policy().get_event_loop() and loop.is_running():
                asyncio.ensure_future(coro, loop=loop)
            else:
                asyncio.run_coroutine_threadsafe(coro, loop)
        except RuntimeError:
            asyncio.run_coroutine_threadsafe(coro, loop)

    def start_receiving(self) -> None:
        if self._transport is None:
            raise RuntimeError("Transport is not initialized.")
        if self._receive_task is not None and not self._receive_task.done():
            return
        loop = asyncio.get_event_loop()
        self._loop = loop
        self._receive_task = loop.create_task(self._receive_loop(), name="sbm-receive")

    async def _receive_loop(self) -> None:
        try:
            async for message in self._transport.receive_async():
                try:
                    await self._handle_message_async(message)
                except Exception as exc:
                    logger.exception("Exception handling message on channel %s: %s", message.channel, exc)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Receive loop crashed: %s", exc)
        finally:
            # Mirror the C#/TS port: when the receive loop terminates we surface
            # one final Disconnected event so anyone waiting on pending requests
            # tears down cleanly.
            self._on_transport_status(ConnectionStatusEventArgs(ConnectionStatus.DISCONNECTED))

    async def _is_message_allowed_async(self, message: Message) -> bool:
        return True

    async def _handle_message_async(self, message: Message) -> None:
        with self._handlers_lock:
            handlers = self._handlers.get(message.channel, ())
        if not handlers:
            return
        if not await self._is_message_allowed_async(message):
            logger.info("Rejected message on channel %s from %s", message.channel, message.sender_id)
            return
        for handler in handlers:
            try:
                response = handler.func(message)
                if inspect.isawaitable(response):
                    response = await response
                if isinstance(response, Message):
                    response.reply_to = message.message_id
                    response.target_id = message.sender_id
                    response.sender_id = self._client_id
                    if self._transport is not None:
                        await self._transport.send_async(response)
            except Exception as exc:
                logger.exception("Handler failure on channel %s: %s", message.channel, exc)
                if handler.is_responding and self._config.error_handler is not None:
                    try:
                        err_response = self._config.error_handler(message, exc)
                    except Exception:
                        logger.exception("Error handler itself threw")
                        err_response = None
                    if isinstance(err_response, Message) and self._transport is not None:
                        err_response.reply_to = message.message_id
                        err_response.target_id = message.sender_id
                        err_response.sender_id = self._client_id
                        await self._transport.send_async(err_response)

    def on(self, channel: str, handler: HandlerFunc, *, is_responding: bool = True) -> Callable[[], None]:
        """
        Register a handler for a channel. Returns an unregister callable.

        Handler signature variants supported (mirrors the C# port's `On` overloads):
        - sync or async
        - returning a Message (response), or None (fire-and-forget)
        """
        new_handler = Handler(func=handler, is_responding=is_responding)
        with self._handlers_lock:
            current = self._handlers.get(channel, ())
            self._handlers[channel] = current + (new_handler,)

        def unregister() -> None:
            with self._handlers_lock:
                current_list = self._handlers.get(channel)
                if not current_list:
                    return
                remaining = tuple(h for h in current_list if h is not new_handler)
                if not remaining:
                    self._handlers.pop(channel, None)
                else:
                    self._handlers[channel] = remaining

        return unregister

    def on_event(self, event: EventType, handler: EventHandlerFunc) -> Callable[[], None]:
        with self._event_handlers_lock:
            current = self._event_handlers.get(event, ())
            self._event_handlers[event] = current + (handler,)

        def unregister() -> None:
            with self._event_handlers_lock:
                current_list = self._event_handlers.get(event)
                if not current_list:
                    return
                remaining = tuple(h for h in current_list if h is not handler)
                if not remaining:
                    self._event_handlers.pop(event, None)
                else:
                    self._event_handlers[event] = remaining

        return unregister

    async def send_async(self, message: Message) -> None:
        if self._transport is None:
            raise RuntimeError("Transport is not initialized.")
        message.sender_id = self._client_id
        await self._transport.send_async(message)

    async def send_request_async(self, request: Message, timeout: float = 15.0) -> Message:
        if self._transport is None:
            raise RuntimeError("Transport is not initialized.")
        loop = asyncio.get_running_loop()
        self._loop = loop

        reply_id = request.message_id
        reply_channel = f"{request.channel}_reply_{reply_id}"
        future: asyncio.Future[Message] = loop.create_future()
        unregister_holder: list[Callable[[], None]] = []
        settled = False

        def settle_unregister() -> None:
            nonlocal settled
            if settled:
                return
            settled = True
            with self._pending_lock:
                self._pending_requests.pop(reply_id, None)
            if unregister_holder:
                unregister_holder[0]()

        def reply_handler(msg: Message):
            if msg.reply_to == reply_id and not future.done():
                future.set_result(msg)
                # SafeUnregister runs in the receive task; scheduling on the
                # same loop avoids re-entrancy with the handler dict lock.
                loop.call_soon(settle_unregister)
            return None

        unregister_holder.append(self.on(reply_channel, reply_handler, is_responding=False))
        with self._pending_lock:
            self._pending_requests[reply_id] = future

        try:
            await self.send_async(request)
        except Exception:
            settle_unregister()
            if not future.done():
                future.cancel()
            raise

        try:
            return await asyncio.wait_for(future, timeout=timeout)
        except asyncio.TimeoutError as exc:
            settle_unregister()
            raise asyncio.TimeoutError(f"Request on {request.channel} timed out after {timeout}s") from exc
        except asyncio.CancelledError:
            settle_unregister()
            raise
        finally:
            settle_unregister()

    def _fail_pending_requests(self, reason: ConnectionStatus) -> None:
        with self._pending_lock:
            if not self._pending_requests:
                return
            pending = list(self._pending_requests.items())
            self._pending_requests.clear()
        for _key, future in pending:
            if not future.done():
                future.set_exception(
                    ConnectionLostException(f"Connection {reason.value} before reply was received.")
                )

    def dispose(self) -> None:
        """Idempotent dispose. Cancels the receive loop and closes the transport."""
        with self._dispose_lock:
            if self._disposed:
                return
            self._disposed = True

        try:
            self._transport.remove_status_listener(self._transport_listener)
        except Exception:
            pass

        if self._receive_task is not None and not self._receive_task.done():
            self._receive_task.cancel()

        try:
            self._transport.close()
        except Exception:
            logger.debug("Transport close raised", exc_info=True)

        self._fail_pending_requests(ConnectionStatus.DISCONNECTED)
