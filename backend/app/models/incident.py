"""
Incident Model
==============
Security incident tracking and management.

Purpose:
- Track security incidents
- Manage incident lifecycle
- Store investigation details
- Link to threats and IOCs
"""

from datetime import datetime, timezone
from typing import List, Optional
from enum import Enum

from sqlalchemy import (
    Column, String, Boolean, DateTime, Text, Integer,
    ForeignKey, Index, Float, Enum as SQLEnum
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import BaseModel, SoftDeleteModel


class IncidentSeverity(str, Enum):
    """Incident severity levels."""
    CRITICAL = "critical"  # Business critical, immediate action required
    HIGH = "high"          # Serious impact, urgent response
    MEDIUM = "medium"      # Moderate impact, timely response
    LOW = "low"            # Minor impact, scheduled response
    INFORMATIONAL = "info" # For awareness only


class IncidentStatus(str, Enum):
    """Incident lifecycle status."""
    NEW = "new"
    TRIAGING = "triaging"
    INVESTIGATING = "investigating"
    CONTAINING = "containing"
    ERADICATING = "eradicating"
    RECOVERING = "recovering"
    RESOLVED = "resolved"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class IncidentCategory(str, Enum):
    """Incident categories."""
    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    PHISHING = "phishing"
    DATA_BREACH = "data_breach"
    UNAUTHORIZED_ACCESS = "unauthorized_access"
    DDOS = "ddos"
    INSIDER_THREAT = "insider_threat"
    APT = "apt"
    VULNERABILITY_EXPLOIT = "vulnerability_exploit"
    POLICY_VIOLATION = "policy_violation"
    MISCONFIGURATION = "misconfiguration"
    OTHER = "other"


class Incident(SoftDeleteModel):
    """
    Security incident record.
    
    Tracks security incidents from detection through resolution,
    including investigation details and AI-generated recommendations.
    """
    
    __tablename__ = "incidents"
    
    # Identifier
    incident_number: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        unique=True,
        index=True
    )
    
    # Basic Info
    title: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
        index=True
    )
    description: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    
    # Classification
    severity: Mapped[str] = mapped_column(
        SQLEnum(IncidentSeverity, name="incident_severity", create_type=False),
        default=IncidentSeverity.MEDIUM,
        nullable=False,
        index=True
    )
    category: Mapped[str] = mapped_column(
        SQLEnum(IncidentCategory, name="incident_category", create_type=False),
        default=IncidentCategory.OTHER,
        nullable=False,
        index=True
    )
    status: Mapped[str] = mapped_column(
        SQLEnum(IncidentStatus, name="incident_status", create_type=False),
        default=IncidentStatus.NEW,
        nullable=False,
        index=True
    )
    
    # Scoring
    priority_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
        index=True
    )
    impact_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False
    )
    
    # Source
    source: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    detection_method: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Affected Systems
    affected_systems: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    affected_users: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    affected_assets_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    
    # MITRE ATT&CK
    mitre_tactics: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    mitre_techniques: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Timeline
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True
    )
    reported_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    contained_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    closed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # SLA Tracking
    sla_breach_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    is_sla_breached: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    
    # Assignment
    assigned_to: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True,
        index=True
    )
    assigned_team: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Related Entities
    related_threat_ids: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    related_ioc_ids: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    related_cve_ids: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Investigation
    root_cause: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    attack_vector: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Containment & Remediation
    containment_actions: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    remediation_actions: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    lessons_learned: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # AI Analysis
    ai_summary: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    ai_recommendations: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    ai_timeline: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Tags
    tags: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # Relationships
    timeline_events: Mapped[List["IncidentTimelineEvent"]] = relationship(
        "IncidentTimelineEvent",
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentTimelineEvent.occurred_at"
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_incidents_severity_status", "severity", "status"),
        Index("ix_incidents_detected", "detected_at"),
        Index("ix_incidents_category_severity", "category", "severity"),
    )
    
    def calculate_mttr(self) -> Optional[float]:
        """Calculate Mean Time To Resolution in hours."""
        if self.resolved_at and self.detected_at:
            delta = self.resolved_at - self.detected_at
            return delta.total_seconds() / 3600
        return None


class IncidentTimelineEvent(BaseModel):
    """
    Incident timeline event.
    
    Tracks activities and changes during incident response.
    """
    
    __tablename__ = "incident_timeline_events"
    
    # Related Incident
    incident_id: Mapped[str] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Event Details
    event_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )  # e.g., "status_change", "comment", "action_taken", "evidence_added"
    
    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Metadata
    metadata: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Actor
    actor_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
        index=True
    )
    actor_name: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    is_automated: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    
    # Timestamp
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True
    )
    
    # Relationship
    incident: Mapped["Incident"] = relationship(
        "Incident",
        back_populates="timeline_events"
    )


class IncidentPlaybook(BaseModel):
    """
    Incident response playbook.
    
    Defines standard procedures for incident types.
    """
    
    __tablename__ = "incident_playbooks"
    
    # Basic Info
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Applicability
    incident_category: Mapped[str] = mapped_column(
        SQLEnum(IncidentCategory, name="playbook_category", create_type=False),
        nullable=False,
        index=True
    )
    severity_threshold: Mapped[Optional[str]] = mapped_column(
        SQLEnum(IncidentSeverity, name="playbook_severity", create_type=False),
        nullable=True
    )
    
    # Playbook Steps
    steps: Mapped[dict] = mapped_column(
        JSONB,
        nullable=False
    )
    
    # Automation
    is_automated: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    automation_config: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Status
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    
    # Metrics
    times_used: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    avg_resolution_time: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
