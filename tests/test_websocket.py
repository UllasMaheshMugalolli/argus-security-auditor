"""Unit tests for WebSocket event stream manager."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock
from backend.app.websocket import ConnectionManager


def test_websocket_connect_disconnect():
    async def run():
        manager = ConnectionManager()
        ws_mock = AsyncMock()

        await manager.connect(ws_mock)
        assert len(manager.active_connections) == 1
        ws_mock.accept.assert_called_once()
        ws_mock.send_json.assert_called_once()

        manager.disconnect(ws_mock)
        assert len(manager.active_connections) == 0

    asyncio.run(run())


def test_websocket_broadcast():
    async def run():
        manager = ConnectionManager()
        ws_mock1 = AsyncMock()
        ws_mock2 = AsyncMock()

        await manager.connect(ws_mock1)
        await manager.connect(ws_mock2)

        await manager.broadcast("scan", {"event": "started", "scan_id": 1})

        assert ws_mock1.send_json.call_count == 2  # welcome + broadcast
        assert ws_mock2.send_json.call_count == 2

    asyncio.run(run())
