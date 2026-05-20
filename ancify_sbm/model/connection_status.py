from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ConnectionStatus(str, Enum):
    CONNECTING = "Connecting"
    CONNECTED = "Connected"
    RECONNECTING = "Reconnecting"
    RECONNECTED = "Reconnected"
    DISCONNECTED = "Disconnected"
    AUTHENTICATING = "Authenticating"
    AUTHENTICATED = "Authenticated"
    FAILED = "Failed"
    CANCELLED = "Cancelled"


@dataclass
class ConnectionStatusEventArgs:
    status: ConnectionStatus
