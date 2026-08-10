"""WebSocket connection manager for real-time live streaming of reasoning traces and pipeline logs.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List
from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger("argus.websocket")


class ConnectionManager:
    """Manages WebSocket client connections and broadcasts live event frames."""

    def __init__(self) -> None:
        self.active_connections: List[WebSocket] = []
        self._loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.append(websocket)
        logger.info("WebSocket client connected. Total clients: %d", len(self.active_connections))
        # Send welcome event
        await websocket.send_json({
            "type": "system",
            "message": "Connected to Argus Live Event Stream",
            "timestamp": asyncio.get_event_loop().time(),
        })

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
            logger.info("WebSocket client disconnected. Total clients: %d", len(self.active_connections))

    async def broadcast(self, event_type: str, data: Dict[str, Any]) -> None:
        """Broadcast a JSON message to all connected clients asynchronously."""
        if not self.active_connections:
            return

        payload = {
            "type": event_type,
            "data": data,
        }

        disconnected: List[WebSocket] = []
        for connection in self.active_connections:
            try:
                await connection.send_json(payload)
            except Exception as exc:
                logger.warning("Failed to send message to WS client: %s", exc)
                disconnected.append(connection)

        for conn in disconnected:
            self.disconnect(conn)

    def broadcast_sync(self, event_type: str, data: Dict[str, Any]) -> None:
        """Helper to broadcast from synchronous code or background threads."""
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast(event_type, data))
        except RuntimeError:
            # If no running loop in current thread
            pass


# Global singleton instance
manager = ConnectionManager()
