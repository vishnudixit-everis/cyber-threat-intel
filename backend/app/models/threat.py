"""
Threat Intelligence Models
==========================
Models for threat data, threat feeds, and intelligence.

Purpose:
- Store threat intelligence data
- Track threat feeds and sources
- Manage threat relationships
- Store AI-generated analysis
"""

from datetime import datetime, timezone
from typing import List, Optional
from enum import Enum

from sqlalchemy import (
    Column, String, Boolean, DateTime, Text, Integer,
    ForeignKey, Index, Float, Enum as SQLEnum
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, TSVECTOR
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import BaseModel, SoftDeleteModel


class ThreatSeverity(str, Enum):
    """Threat severity levels aligned with CVSS."""
    CRITICAL = "critical"    # 9.0 - 10.0
    HIGH = "high"           # 7.0 - 8.9
    MEDIUM = "medium"       # 4.0 - 6.9
    LOW = "low"             # 0.1 - 3.9
    INFORMATIONAL = "info"  # 0.0


class ThreatCategory(str, Enum):
    """Threat categories based on MITRE ATT&CK."""
    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    PHISHING = "phishing"
    APT = "apt"
    VULNERABILITY = "vulnerability"
    DATA_BREACH = "data_breach"
    DDOS = "ddos"
    INSIDER_THREAT = "insider_threat"
    SUPPLY_CHAIN = "supply_chain"
    ZERO_DAY = "zero_day"
    CRYPTOJACKING = "cryptojacking"
    BOT = "bot"
    TROJAN = "trojan"
    WORM = "worm"
    OTHER = "other"


class ThreatStatus(str, Enum):
    """Threat processing status."""
    NEW = "new"
    ANALYZING = "analyzing"
    ANALYZED = "analyzed"
    VERIFIED = "verified"
    FALSE_POSITIVE = "false_positive"
    ARCHIVED = "archived"


class ThreatFeedType(str, Enum):
    """Types of threat intelligence feeds."""
    RSS = "rss"
    API = "api"
    CSV = "csv"
    STIX = "stix"
    TAXII = "taxii"
    JSON = "json"
    CUSTOM = "custom"


class Threat(SoftDeleteModel):
    """
    Core threat intelligence record.
    
    Stores threat data collected from various sources,
    AI analysis results, and related metadata.
    """
    
    __tablename__ = "threats"
    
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
        SQLEnum(ThreatSeverity, name="threat_severity", create_type=False),
        default=ThreatSeverity.MEDIUM,
        nullable=False,
        index=True
    )
    category: Mapped[str] = mapped_column(
        SQLEnum(ThreatCategory, name="threat_category", create_type=False),
        default=ThreatCategory.OTHER,
        nullable=False,
        index=True
    )
    status: Mapped[str] = mapped_column(
        SQLEnum(ThreatStatus, name="threat_status", create_type=False),
        default=ThreatStatus.NEW,
        nullable=False,
        index=True
    )
    
    # Scoring
    risk_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
        index=True
    )
    confidence_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False
    )
    
    # Source Information
    source_feed_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("threat_feeds.id"),
        nullable=True,
        index=True
    )
    source_url: Mapped[Optional[str]] = mapped_column(
        String(2000),
        nullable=True
    )
    source_name: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    original_id: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True,
        index=True
    )
    
    # Timestamps
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    published_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # MITRE ATT&CK Mapping
    mitre_tactics: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    mitre_techniques: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Tags and Keywords
    tags: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # AI Analysis
    ai_summary: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    ai_analysis: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    ai_recommendations: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Raw Data
    raw_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Full-text Search
    search_vector: Mapped[Optional[str]] = mapped_column(
        TSVECTOR,
        nullable=True
    )
    
    # Relationships
    source_feed: Mapped[Optional["ThreatFeed"]] = relationship(
        "ThreatFeed",
        back_populates="threats"
    )
    iocs: Mapped[List["IOC"]] = relationship(
        "IOC",
        back_populates="threat",
        cascade="all, delete-orphan"
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_threats_severity_status", "severity", "status"),
        Index("ix_threats_category_created", "category", "created_at"),
        Index("ix_threats_search", "search_vector", postgresql_using="gin"),
        Index("ix_threats_risk_score", "risk_score", postgresql_ops={"risk_score": "DESC"}),
    )


class ThreatFeed(BaseModel):
    """
    Threat intelligence feed configuration.
    
    Stores feed sources, schedules, and processing settings.
    """
    
    __tablename__ = "threat_feeds"
    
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
    
    # Feed Configuration
    feed_type: Mapped[str] = mapped_column(
        SQLEnum(ThreatFeedType, name="feed_type", create_type=False),
        nullable=False
    )
    url: Mapped[str] = mapped_column(
        String(2000),
        nullable=False
    )
    
    # Authentication
    auth_type: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True
    )
    auth_config: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Scheduling
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False,
        index=True
    )
    fetch_interval_minutes: Mapped[int] = mapped_column(
        Integer,
        default=60,
        nullable=False
    )
    last_fetch_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    next_fetch_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Statistics
    total_threats: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    fetch_success_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    fetch_error_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    last_error: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Processing Configuration
    parsing_config: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Reliability Score (0-100)
    reliability_score: Mapped[int] = mapped_column(
        Integer,
        default=50,
        nullable=False
    )
    
    # Relationships
    threats: Mapped[List["Threat"]] = relationship(
        "Threat",
        back_populates="source_feed"
    )


class ThreatRelationship(BaseModel):
    """
    Relationships between threats.
    
    Tracks connections like variants, campaigns, or related attacks.
    """
    
    __tablename__ = "threat_relationships"
    
    # Related Threats
    source_threat_id: Mapped[str] = mapped_column(
        ForeignKey("threats.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    target_threat_id: Mapped[str] = mapped_column(
        ForeignKey("threats.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Relationship Type
    relationship_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )  # e.g., "variant_of", "related_to", "evolved_from", "same_campaign"
    
    # Confidence
    confidence: Mapped[float] = mapped_column(
        Float,
        default=0.5,
        nullable=False
    )
    
    # Additional Info
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    evidence: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Constraints
    __table_args__ = (
        Index(
            "ix_threat_relationships_unique",
            "source_threat_id", "target_threat_id", "relationship_type",
            unique=True
        ),
    )


class ThreatActor(BaseModel):
    """
    Threat actor / adversary group tracking.
    """
    
    __tablename__ = "threat_actors"
    
    # Identity
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True
    )
    aliases: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Classification
    actor_type: Mapped[str] = mapped_column(
        String(50),
        nullable=False
    )  # e.g., "nation_state", "criminal", "hacktivist", "insider"
    
    # Attribution
    country: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    motivation: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )  # e.g., "financial", "espionage", "sabotage"
    
    # Description
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Known TTPs
    mitre_techniques: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Activity
    first_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    last_seen: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    
    # AI Analysis
    ai_profile: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
