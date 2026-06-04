"""
AI Chat API Endpoints
=====================
WebSocket and REST endpoints for AI-powered threat intelligence chat.

Endpoints:
- POST /chat - Send chat message
- GET /chat/history - Get chat history
- WebSocket /chat/ws - Real-time chat
"""

from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import json
import asyncio

from fastapi import APIRouter, Depends, HTTPException, status, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_
from pydantic import BaseModel, Field

from app.core.logging import get_logger
from app.core.security import get_current_user_token, TokenPayload, PermissionChecker, Permission
from app.db.session import get_db
from app.models.audit import ChatHistory, ChatSession

logger = get_logger(__name__)
router = APIRouter()


# ===================
# Pydantic Models
# ===================

class ChatMessage(BaseModel):
    role: str = Field(pattern="^(user|assistant|system)$")
    content: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Optional[Dict[str, Any]] = None


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    session_id: Optional[str] = None
    context: Optional[Dict[str, Any]] = None
    use_rag: bool = True
    include_sources: bool = True


class ChatResponse(BaseModel):
    session_id: str
    message: ChatMessage
    sources: List[Dict[str, Any]] = []
    processing_time: float
    tokens_used: Optional[int] = None


class ChatHistoryResponse(BaseModel):
    session_id: str
    messages: List[ChatMessage]
    created_at: datetime
    updated_at: datetime


class ChatSessionResponse(BaseModel):
    id: str
    title: Optional[str] = None
    message_count: int
    created_at: datetime
    last_message_at: datetime


class ChatSessionsListResponse(BaseModel):
    sessions: List[ChatSessionResponse]
    total: int


# ===================
# Connection Manager for WebSocket
# ===================

class ConnectionManager:
    """Manages WebSocket connections for real-time chat."""
    
    def __init__(self):
        self.active_connections: Dict[str, List[WebSocket]] = {}
    
    async def connect(self, websocket: WebSocket, user_id: str):
        await websocket.accept()
        if user_id not in self.active_connections:
            self.active_connections[user_id] = []
        self.active_connections[user_id].append(websocket)
        logger.info(f"WebSocket connected: user={user_id}")
    
    def disconnect(self, websocket: WebSocket, user_id: str):
        if user_id in self.active_connections:
            if websocket in self.active_connections[user_id]:
                self.active_connections[user_id].remove(websocket)
            if not self.active_connections[user_id]:
                del self.active_connections[user_id]
        logger.info(f"WebSocket disconnected: user={user_id}")
    
    async def send_message(self, message: dict, user_id: str):
        if user_id in self.active_connections:
            for connection in self.active_connections[user_id]:
                try:
                    await connection.send_json(message)
                except Exception as e:
                    logger.error(f"Failed to send message: {e}")
    
    async def broadcast(self, message: dict):
        for user_id, connections in self.active_connections.items():
            for connection in connections:
                try:
                    await connection.send_json(message)
                except Exception as e:
                    logger.error(f"Failed to broadcast: {e}")


manager = ConnectionManager()


# ===================
# Chat Message Endpoint
# ===================

@router.post(
    "",
    response_model=ChatResponse,
    summary="Send chat message"
)
async def send_chat_message(
    chat_request: ChatRequest,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Send a message to the AI threat intelligence assistant.
    
    Features:
    - RAG-enhanced responses from knowledge base
    - Multi-agent analysis for complex queries
    - Source attribution for answers
    - Context-aware conversations
    """
    import time
    start_time = time.time()
    
    from app.rag.pipeline import RAGPipeline
    from app.agents.crew.threat_intel_crew import ThreatIntelCrew
    
    # Get or create session
    session_id = chat_request.session_id
    if not session_id:
        # Create new session
        new_session = ChatSession(
            user_id=token.sub,
            title=chat_request.message[:50] + "..." if len(chat_request.message) > 50 else chat_request.message
        )
        db.add(new_session)
        await db.commit()
        await db.refresh(new_session)
        session_id = str(new_session.id)
    
    try:
        sources = []
        response_content = ""
        
        # Use RAG if enabled
        if chat_request.use_rag:
            rag_pipeline = RAGPipeline()
            
            # Search knowledge base
            rag_results = await rag_pipeline.query(
                query=chat_request.message,
                top_k=5
            )
            
            sources = [
                {
                    "content": r["content"][:200] + "..." if len(r["content"]) > 200 else r["content"],
                    "source": r.get("metadata", {}).get("source", "Knowledge Base"),
                    "relevance": r.get("score", 0)
                }
                for r in rag_results.get("results", [])
            ]
            
            # Build context from RAG results
            rag_context = "\n\n".join([
                f"[Source: {s['source']}]\n{s['content']}"
                for s in sources
            ])
        else:
            rag_context = ""
        
        # Process with AI agent
        crew = ThreatIntelCrew(verbose=False)
        
        ai_response = await crew.chat(
            message=chat_request.message,
            context=rag_context,
            additional_context=chat_request.context
        )
        
        response_content = ai_response.get("response", "I apologize, but I couldn't generate a response.")
        
        # Save messages to history
        user_message = ChatHistory(
            session_id=session_id,
            role="user",
            content=chat_request.message,
            metadata=chat_request.context
        )
        
        assistant_message = ChatHistory(
            session_id=session_id,
            role="assistant",
            content=response_content,
            metadata={
                "sources": sources if chat_request.include_sources else [],
                "tokens": ai_response.get("tokens_used")
            }
        )
        
        db.add(user_message)
        db.add(assistant_message)
        await db.commit()
        
        processing_time = time.time() - start_time
        
        return ChatResponse(
            session_id=session_id,
            message=ChatMessage(
                role="assistant",
                content=response_content,
                metadata={"tokens": ai_response.get("tokens_used")}
            ),
            sources=sources if chat_request.include_sources else [],
            processing_time=processing_time,
            tokens_used=ai_response.get("tokens_used")
        )
        
    except Exception as e:
        logger.error(f"Chat processing failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Chat processing failed: {str(e)}"
        )


# ===================
# Chat History
# ===================

@router.get(
    "/history/{session_id}",
    response_model=ChatHistoryResponse,
    summary="Get chat history"
)
async def get_chat_history(
    session_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get chat history for a specific session.
    """
    # Verify session belongs to user
    session_result = await db.execute(
        select(ChatSession).where(
            and_(
                ChatSession.id == session_id,
                ChatSession.user_id == token.sub
            )
        )
    )
    session = session_result.scalar_one_or_none()
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat session not found"
        )
    
    # Get messages
    result = await db.execute(
        select(ChatHistory)
        .where(ChatHistory.session_id == session_id)
        .order_by(ChatHistory.created_at)
    )
    messages = result.scalars().all()
    
    return ChatHistoryResponse(
        session_id=session_id,
        messages=[
            ChatMessage(
                role=m.role,
                content=m.content,
                timestamp=m.created_at,
                metadata=m.metadata
            )
            for m in messages
        ],
        created_at=session.created_at,
        updated_at=session.updated_at
    )


# ===================
# List Chat Sessions
# ===================

@router.get(
    "/sessions",
    response_model=ChatSessionsListResponse,
    summary="List chat sessions"
)
async def list_chat_sessions(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """
    List user's chat sessions.
    """
    query = select(ChatSession).where(ChatSession.user_id == token.sub)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()
    
    # Apply pagination
    query = query.order_by(ChatSession.updated_at.desc())
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    
    result = await db.execute(query)
    sessions = result.scalars().all()
    
    session_responses = []
    for s in sessions:
        # Get message count
        msg_count_result = await db.execute(
            select(func.count()).where(ChatHistory.session_id == str(s.id))
        )
        msg_count = msg_count_result.scalar_one()
        
        session_responses.append(ChatSessionResponse(
            id=str(s.id),
            title=s.title,
            message_count=msg_count,
            created_at=s.created_at,
            last_message_at=s.updated_at
        ))
    
    return ChatSessionsListResponse(
        sessions=session_responses,
        total=total
    )


# ===================
# Delete Chat Session
# ===================

@router.delete(
    "/sessions/{session_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete chat session"
)
async def delete_chat_session(
    session_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Delete a chat session and all its messages.
    """
    session_result = await db.execute(
        select(ChatSession).where(
            and_(
                ChatSession.id == session_id,
                ChatSession.user_id == token.sub
            )
        )
    )
    session = session_result.scalar_one_or_none()
    
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chat session not found"
        )
    
    # Delete messages first
    await db.execute(
        ChatHistory.__table__.delete().where(ChatHistory.session_id == session_id)
    )
    
    # Delete session
    await db.delete(session)
    await db.commit()
    
    logger.info(f"Deleted chat session: {session_id}")


# ===================
# WebSocket Chat
# ===================

@router.websocket("/ws/{token}")
async def websocket_chat(
    websocket: WebSocket,
    token: str,
    db: AsyncSession = Depends(get_db),
):
    """
    WebSocket endpoint for real-time chat.
    
    Message format:
    ```json
    {
        "type": "message",
        "content": "User message here",
        "session_id": "optional-session-id"
    }
    ```
    """
    from app.core.security import decode_token
    
    try:
        # Validate token
        payload = decode_token(token)
        user_id = payload.sub
        
        await manager.connect(websocket, user_id)
        
        try:
            while True:
                data = await websocket.receive_json()
                
                if data.get("type") == "message":
                    # Process message
                    message_content = data.get("content", "")
                    session_id = data.get("session_id")
                    
                    # Send acknowledgment
                    await websocket.send_json({
                        "type": "ack",
                        "status": "processing"
                    })
                    
                    # Process with AI (simplified)
                    try:
                        from app.agents.crew.threat_intel_crew import ThreatIntelCrew
                        crew = ThreatIntelCrew(verbose=False)
                        
                        ai_response = await crew.chat(message=message_content)
                        
                        await websocket.send_json({
                            "type": "response",
                            "content": ai_response.get("response", ""),
                            "session_id": session_id,
                            "timestamp": datetime.now(timezone.utc).isoformat()
                        })
                        
                    except Exception as e:
                        await websocket.send_json({
                            "type": "error",
                            "message": str(e)
                        })
                
                elif data.get("type") == "ping":
                    await websocket.send_json({"type": "pong"})
                    
        except WebSocketDisconnect:
            manager.disconnect(websocket, user_id)
            
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
        await websocket.close(code=4001, reason="Authentication failed")


# ===================
# Suggested Queries
# ===================

@router.get(
    "/suggestions",
    summary="Get suggested queries"
)
async def get_suggestions(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
):
    """
    Get suggested queries for the chat interface.
    """
    return {
        "suggestions": [
            "What are the latest APT threats targeting financial institutions?",
            "Analyze the MITRE ATT&CK techniques used by Lazarus Group",
            "Generate a threat briefing on ransomware trends this month",
            "What IOCs are associated with recent phishing campaigns?",
            "Provide containment strategies for a suspected BEC compromise",
            "List critical CVEs affecting Apache products in the last 30 days",
            "What are the indicators of a supply chain attack?",
            "Summarize threat actor TTPs for Cozy Bear"
        ]
    }
