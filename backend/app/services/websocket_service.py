"""
WebSocket Service
=================
Real-time WebSocket communication for live updates.
"""

from typing import Dict, List, Any, Optional, Set
from datetime import datetime, timezone
import asyncio
import json

from fastapi import WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from app.core.logging import get_logger

logger = get_logger(__name__)


class WebSocketMessage(BaseModel):
    """WebSocket message structure."""
    type: str
    channel: str
    data: Dict[str, Any]
    timestamp: str = None
    
    def __init__(self, **data):
        if "timestamp" not in data:
            data["timestamp"] = datetime.now(timezone.utc).isoformat()
        super().__init__(**data)


class WebSocketManager:
    """
    Manages WebSocket connections and message broadcasting.
    
    Features:
    - User-specific connections
    - Channel-based subscriptions
    - Broadcast to all or specific users
    - Connection health monitoring
    """
    
    def __init__(self):
        # Map user_id to their WebSocket connections
        self.user_connections: Dict[str, Set[WebSocket]] = {}
        
        # Map channel to subscribed user_ids
        self.channel_subscriptions: Dict[str, Set[str]] = {}
        
        # Track all active connections
        self.active_connections: Set[WebSocket] = set()
        
        # Connection metadata
        self.connection_metadata: Dict[WebSocket, Dict[str, Any]] = {}
    
    async def connect(
        self,
        websocket: WebSocket,
        user_id: str,
        channels: List[str] = None
    ) -> None:
        """
        Accept a new WebSocket connection.
        
        Args:
            websocket: The WebSocket connection
            user_id: The user's ID
            channels: Optional list of channels to subscribe to
        """
        await websocket.accept()
        
        # Track connection
        self.active_connections.add(websocket)
        
        if user_id not in self.user_connections:
            self.user_connections[user_id] = set()
        self.user_connections[user_id].add(websocket)
        
        # Store metadata
        self.connection_metadata[websocket] = {
            "user_id": user_id,
            "connected_at": datetime.now(timezone.utc),
            "channels": set(channels or ["general"])
        }
        
        # Subscribe to channels
        for channel in (channels or ["general"]):
            if channel not in self.channel_subscriptions:
                self.channel_subscriptions[channel] = set()
            self.channel_subscriptions[channel].add(user_id)
        
        logger.info(f"WebSocket connected: user={user_id}, channels={channels}")
        
        # Send welcome message
        await self.send_to_user(
            user_id,
            WebSocketMessage(
                type="connected",
                channel="system",
                data={"message": "Connected to real-time updates"}
            )
        )
    
    def disconnect(self, websocket: WebSocket) -> None:
        """
        Handle WebSocket disconnection.
        """
        if websocket not in self.active_connections:
            return
        
        self.active_connections.discard(websocket)
        
        # Get metadata
        metadata = self.connection_metadata.pop(websocket, {})
        user_id = metadata.get("user_id")
        
        if user_id and user_id in self.user_connections:
            self.user_connections[user_id].discard(websocket)
            
            # Clean up empty user entries
            if not self.user_connections[user_id]:
                del self.user_connections[user_id]
                
                # Remove from channel subscriptions
                for channel in list(self.channel_subscriptions.keys()):
                    self.channel_subscriptions[channel].discard(user_id)
                    if not self.channel_subscriptions[channel]:
                        del self.channel_subscriptions[channel]
        
        logger.info(f"WebSocket disconnected: user={user_id}")
    
    async def send_to_user(
        self,
        user_id: str,
        message: WebSocketMessage
    ) -> None:
        """
        Send a message to all connections of a specific user.
        """
        if user_id not in self.user_connections:
            return
        
        message_dict = message.model_dump()
        
        disconnected = set()
        for websocket in self.user_connections[user_id]:
            try:
                await websocket.send_json(message_dict)
            except Exception as e:
                logger.error(f"Failed to send to user {user_id}: {e}")
                disconnected.add(websocket)
        
        # Clean up failed connections
        for ws in disconnected:
            self.disconnect(ws)
    
    async def send_to_channel(
        self,
        channel: str,
        message: WebSocketMessage
    ) -> None:
        """
        Send a message to all users subscribed to a channel.
        """
        if channel not in self.channel_subscriptions:
            return
        
        message.channel = channel
        
        for user_id in list(self.channel_subscriptions[channel]):
            await self.send_to_user(user_id, message)
    
    async def broadcast(
        self,
        message: WebSocketMessage,
        exclude_users: Set[str] = None
    ) -> None:
        """
        Broadcast a message to all connected users.
        """
        exclude_users = exclude_users or set()
        
        for user_id in list(self.user_connections.keys()):
            if user_id not in exclude_users:
                await self.send_to_user(user_id, message)
    
    async def subscribe_to_channel(
        self,
        websocket: WebSocket,
        channel: str
    ) -> None:
        """
        Subscribe a connection to a channel.
        """
        if websocket not in self.connection_metadata:
            return
        
        user_id = self.connection_metadata[websocket]["user_id"]
        
        if channel not in self.channel_subscriptions:
            self.channel_subscriptions[channel] = set()
        
        self.channel_subscriptions[channel].add(user_id)
        self.connection_metadata[websocket]["channels"].add(channel)
        
        await self.send_to_user(
            user_id,
            WebSocketMessage(
                type="subscribed",
                channel=channel,
                data={"channel": channel}
            )
        )
    
    async def unsubscribe_from_channel(
        self,
        websocket: WebSocket,
        channel: str
    ) -> None:
        """
        Unsubscribe a connection from a channel.
        """
        if websocket not in self.connection_metadata:
            return
        
        user_id = self.connection_metadata[websocket]["user_id"]
        
        if channel in self.channel_subscriptions:
            self.channel_subscriptions[channel].discard(user_id)
        
        if websocket in self.connection_metadata:
            self.connection_metadata[websocket]["channels"].discard(channel)
    
    def get_connection_count(self) -> int:
        """Get total number of active connections."""
        return len(self.active_connections)
    
    def get_user_count(self) -> int:
        """Get number of unique connected users."""
        return len(self.user_connections)
    
    def get_channel_info(self, channel: str) -> Dict[str, Any]:
        """Get information about a channel."""
        return {
            "channel": channel,
            "subscriber_count": len(self.channel_subscriptions.get(channel, set()))
        }


# Global WebSocket manager instance
ws_manager = WebSocketManager()


# ===================
# Event Publishers
# ===================

async def publish_threat_event(
    event_type: str,
    threat_data: Dict[str, Any]
) -> None:
    """Publish a threat-related event to subscribed clients."""
    await ws_manager.send_to_channel(
        "threats",
        WebSocketMessage(
            type=f"threat.{event_type}",
            channel="threats",
            data=threat_data
        )
    )


async def publish_ioc_event(
    event_type: str,
    ioc_data: Dict[str, Any]
) -> None:
    """Publish an IOC-related event."""
    await ws_manager.send_to_channel(
        "iocs",
        WebSocketMessage(
            type=f"ioc.{event_type}",
            channel="iocs",
            data=ioc_data
        )
    )


async def publish_alert(
    alert_data: Dict[str, Any],
    target_users: List[str] = None
) -> None:
    """
    Publish an alert to users.
    
    If target_users is specified, only send to those users.
    Otherwise, broadcast to all users subscribed to alerts.
    """
    message = WebSocketMessage(
        type="alert",
        channel="alerts",
        data=alert_data
    )
    
    if target_users:
        for user_id in target_users:
            await ws_manager.send_to_user(user_id, message)
    else:
        await ws_manager.send_to_channel("alerts", message)


async def publish_incident_update(
    incident_id: str,
    update_data: Dict[str, Any]
) -> None:
    """Publish incident update."""
    await ws_manager.send_to_channel(
        f"incident.{incident_id}",
        WebSocketMessage(
            type="incident.update",
            channel=f"incident.{incident_id}",
            data=update_data
        )
    )


# ===================
# Heartbeat Task
# ===================

async def heartbeat_task():
    """
    Periodic heartbeat to keep connections alive.
    Run this in a background task.
    """
    while True:
        await asyncio.sleep(30)  # Every 30 seconds
        
        message = WebSocketMessage(
            type="heartbeat",
            channel="system",
            data={"status": "alive"}
        )
        
        await ws_manager.broadcast(message)
