"""
Audit Log Model
===============
Security audit trail and activity logging.

Purpose:
- Track all security-relevant actions
- Compliance and forensic analysis
- User activity monitoring
- System event logging
"""

from datetime import datetime, timezone
from typing import Optional
from enum import Enum

from sqlalchemy import (
    Column, String, DateTime, Text, Integer,
    Index, Enum as SQLEnum
)
from sqlalchemy.dialects.postgresql import JSONB, INET
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import BaseModel


class AuditEventType(str, Enum):
    """Types of audit events."""
    # Authentication
    AUTH_LOGIN = "auth.login"
    AUTH_LOGOUT = "auth.logout"
    AUTH_LOGIN_FAILED = "auth.login_failed"
    AUTH_PASSWORD_CHANGE = "auth.password_change"
    AUTH_MFA_ENABLED = "auth.mfa_enabled"
    AUTH_MFA_DISABLED = "auth.mfa_disabled"
    AUTH_TOKEN_REFRESH = "auth.token_refresh"
    AUTH_SESSION_REVOKED = "auth.session_revoked"
    
    # User Management
    USER_CREATED = "user.created"
    USER_UPDATED = "user.updated"
    USER_DELETED = "user.deleted"
    USER_ROLE_CHANGED = "user.role_changed"
    USER_SUSPENDED = "user.suspended"
    USER_ACTIVATED = "user.activated"
    
    # API Keys
    API_KEY_CREATED = "api_key.created"
    API_KEY_REVOKED = "api_key.revoked"
    API_KEY_USED = "api_key.used"
    
    # Resources
    RESOURCE_CREATED = "resource.created"
    RESOURCE_UPDATED = "resource.updated"
    RESOURCE_DELETED = "resource.deleted"
    RESOURCE_ACCESSED = "resource.accessed"
    RESOURCE_EXPORTED = "resource.exported"
    
    # Threats
    THREAT_DETECTED = "threat.detected"
    THREAT_ANALYZED = "threat.analyzed"
    THREAT_DISMISSED = "threat.dismissed"
    
    # Incidents
    INCIDENT_CREATED = "incident.created"
    INCIDENT_UPDATED = "incident.updated"
    INCIDENT_ESCALATED = "incident.escalated"
    INCIDENT_RESOLVED = "incident.resolved"
    
    # Reports
    REPORT_GENERATED = "report.generated"
    REPORT_DOWNLOADED = "report.downloaded"
    REPORT_SHARED = "report.shared"
    
    # AI/Agents
    AI_QUERY = "ai.query"
    AGENT_TASK_STARTED = "agent.task_started"
    AGENT_TASK_COMPLETED = "agent.task_completed"
    AGENT_TASK_FAILED = "agent.task_failed"
    
    # System
    SYSTEM_CONFIG_CHANGED = "system.config_changed"
    SYSTEM_ERROR = "system.error"
    RATE_LIMIT_EXCEEDED = "system.rate_limit"
    
    # Data
    DATA_IMPORT = "data.import"
    DATA_EXPORT = "data.export"
    DATA_PURGE = "data.purge"


class AuditOutcome(str, Enum):
    """Outcome of audited action."""
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"
    ERROR = "error"


class AuditLog(BaseModel):
    """
    Security audit log entry.
    
    Records all security-relevant events for compliance
    and forensic analysis. Immutable once created.
    """
    
    __tablename__ = "audit_logs"
    
    # Event Type
    event_type: Mapped[str] = mapped_column(
        SQLEnum(AuditEventType, name="audit_event_type", create_type=False),
        nullable=False,
        index=True
    )
    
    # Outcome
    outcome: Mapped[str] = mapped_column(
        SQLEnum(AuditOutcome, name="audit_outcome", create_type=False),
        default=AuditOutcome.SUCCESS,
        nullable=False,
        index=True
    )
    
    # Actor (who performed the action)
    actor_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
        index=True
    )
    actor_email: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    actor_type: Mapped[str] = mapped_column(
        String(50),
        default="user",
        nullable=False
    )  # user, system, api_key, agent
    
    # Target (what was acted upon)
    resource_type: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True,
        index=True
    )
    resource_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
        index=True
    )
    resource_name: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Action Details
    action: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Request Context
    ip_address: Mapped[Optional[str]] = mapped_column(
        String(45),  # IPv6 max length
        nullable=True,
        index=True
    )
    user_agent: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    request_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        nullable=True,
        index=True
    )
    
    # Additional Data
    old_values: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    new_values: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    metadata: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Error Details (for failures)
    error_code: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True
    )
    error_message: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Timestamp (use created_at from BaseModel)
    
    # Indexes for common queries
    __table_args__ = (
        Index("ix_audit_logs_event_outcome", "event_type", "outcome"),
        Index("ix_audit_logs_actor_created", "actor_id", "created_at"),
        Index("ix_audit_logs_resource", "resource_type", "resource_id"),
        Index("ix_audit_logs_created_desc", "created_at", postgresql_ops={"created_at": "DESC"}),
        Index("ix_audit_logs_ip_created", "ip_address", "created_at"),
    )


class AgentActivityLog(BaseModel):
    """
    AI Agent activity logging.
    
    Tracks all agent operations for monitoring
    and debugging purposes.
    """
    
    __tablename__ = "agent_activity_logs"
    
    # Agent Info
    agent_name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True
    )
    agent_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )
    
    # Task Info
    task_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True
    )
    task_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    task_description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Status
    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True
    )  # started, running, completed, failed
    
    # Timing
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    duration_seconds: Mapped[Optional[float]] = mapped_column(
        Integer,
        nullable=True
    )
    
    # Input/Output
    input_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    output_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # LLM Usage
    llm_calls: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    tokens_used: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    estimated_cost: Mapped[Optional[float]] = mapped_column(
        Integer,
        nullable=True
    )
    
    # Error Info
    error_message: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    error_traceback: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Triggered By
    triggered_by: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True
    )
    trigger_type: Mapped[str] = mapped_column(
        String(50),
        default="manual",
        nullable=False
    )  # manual, scheduled, event, api
    
    # Indexes
    __table_args__ = (
        Index("ix_agent_logs_agent_status", "agent_name", "status"),
        Index("ix_agent_logs_task", "task_id"),
        Index("ix_agent_logs_started", "started_at"),
    )


class ChatHistory(BaseModel):
    """
    AI Chat conversation history.
    
    Stores conversations with the AI assistant
    for context and audit purposes.
    """
    
    __tablename__ = "chat_histories"
    
    # Session Info
    session_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True
    )
    
    # User
    user_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
        index=True
    )
    
    # Message
    role: Mapped[str] = mapped_column(
        String(20),
        nullable=False
    )  # user, assistant, system
    content: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    
    # Metadata
    message_metadata: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Token Usage
    tokens: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True
    )
    
    # Response Time (for assistant messages)
    response_time_ms: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True
    )
    
    # Feedback
    feedback_rating: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True
    )  # 1-5 rating
    feedback_text: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_chat_session_created", "session_id", "created_at"),
        Index("ix_chat_user_created", "user_id", "created_at"),
    )


class EmbeddingMetadata(BaseModel):
    """
    Vector embedding metadata for RAG pipeline.
    
    Tracks embedded documents for the knowledge base.
    """
    
    __tablename__ = "embedding_metadata"
    
    # Document Info
    document_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        index=True
    )
    chunk_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True
    )
    
    # Source
    source_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        index=True
    )  # mitre_attack, nvd, cisa, blog, pdf, etc.
    source_url: Mapped[Optional[str]] = mapped_column(
        String(2000),
        nullable=True
    )
    source_name: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Content Info
    title: Mapped[Optional[str]] = mapped_column(
        String(500),
        nullable=True
    )
    chunk_index: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    chunk_text: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    token_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    
    # Embedding Info
    embedding_model: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )
    embedding_dimension: Mapped[int] = mapped_column(
        Integer,
        nullable=False
    )
    
    # Vector DB Reference
    vector_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        nullable=True,
        index=True
    )
    
    # Metadata
    metadata: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Status
    is_indexed: Mapped[bool] = mapped_column(
        Integer,
        default=True,
        nullable=False
    )
    indexed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_embeddings_source_doc", "source_type", "document_id"),
        Index("ix_embeddings_indexed", "is_indexed"),
    )
