"""
IOC (Indicators of Compromise) Model
=====================================
Models for tracking malicious indicators.

Purpose:
- Store and classify IOCs
- Track IOC relationships
- Manage enrichment data
- Support correlation analysis
"""

from datetime import datetime, timezone
from typing import List, Optional
from enum import Enum

from sqlalchemy import (
    Column, String, Boolean, DateTime, Text, Integer,
    ForeignKey, Index, Float, Enum as SQLEnum, UniqueConstraint
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, INET, CIDR
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import BaseModel, SoftDeleteModel


class IOCType(str, Enum):
    """Types of Indicators of Compromise."""
    IP_ADDRESS = "ip"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    FILE_HASH_MD5 = "hash_md5"
    FILE_HASH_SHA1 = "hash_sha1"
    FILE_HASH_SHA256 = "hash_sha256"
    FILE_NAME = "filename"
    FILE_PATH = "filepath"
    REGISTRY_KEY = "registry"
    USER_AGENT = "useragent"
    MUTEX = "mutex"
    CERTIFICATE = "certificate"
    CVE = "cve"
    BITCOIN_ADDRESS = "bitcoin"
    JA3_HASH = "ja3"
    YARA_RULE = "yara"
    SNORT_RULE = "snort"
    OTHER = "other"


class IOCStatus(str, Enum):
    """IOC verification status."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    EXPIRED = "expired"
    WHITELISTED = "whitelisted"
    FALSE_POSITIVE = "false_positive"
    INVESTIGATING = "investigating"


class IOCConfidence(str, Enum):
    """IOC confidence level."""
    HIGH = "high"         # 80-100%
    MEDIUM = "medium"     # 50-79%
    LOW = "low"          # 20-49%
    UNKNOWN = "unknown"  # < 20%


class IOC(SoftDeleteModel):
    """
    Indicator of Compromise record.
    
    Stores malicious indicators with enrichment data
    and correlation information.
    """
    
    __tablename__ = "iocs"
    
    # Indicator Data
    value: Mapped[str] = mapped_column(
        String(2000),
        nullable=False,
        index=True
    )
    ioc_type: Mapped[str] = mapped_column(
        SQLEnum(IOCType, name="ioc_type", create_type=False),
        nullable=False,
        index=True
    )
    
    # Normalized value (lowercase, trimmed, etc.)
    normalized_value: Mapped[str] = mapped_column(
        String(2000),
        nullable=False,
        index=True
    )
    
    # Classification
    status: Mapped[str] = mapped_column(
        SQLEnum(IOCStatus, name="ioc_status", create_type=False),
        default=IOCStatus.ACTIVE,
        nullable=False,
        index=True
    )
    confidence: Mapped[str] = mapped_column(
        SQLEnum(IOCConfidence, name="ioc_confidence", create_type=False),
        default=IOCConfidence.UNKNOWN,
        nullable=False
    )
    
    # Scoring
    maliciousness_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
        index=True
    )
    
    # Source
    threat_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("threats.id", ondelete="SET NULL"),
        nullable=True,
        index=True
    )
    source: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    source_url: Mapped[Optional[str]] = mapped_column(
        String(2000),
        nullable=True
    )
    
    # Context
    context: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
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
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Detection count
    sightings: Mapped[int] = mapped_column(
        Integer,
        default=1,
        nullable=False
    )
    
    # Tags
    tags: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # Enrichment Data
    enrichment: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # MITRE ATT&CK
    mitre_techniques: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Relationships
    threat: Mapped[Optional["Threat"]] = relationship(
        "Threat",
        back_populates="iocs"
    )
    
    # Constraints and Indexes
    __table_args__ = (
        UniqueConstraint("ioc_type", "normalized_value", name="uq_ioc_type_value"),
        Index("ix_iocs_type_status", "ioc_type", "status"),
        Index("ix_iocs_first_seen", "first_seen"),
        Index("ix_iocs_score", "maliciousness_score"),
    )
    
    @classmethod
    def normalize_value(cls, value: str, ioc_type: IOCType) -> str:
        """
        Normalize IOC value for deduplication.
        
        Args:
            value: Raw IOC value
            ioc_type: Type of IOC
            
        Returns:
            Normalized value
        """
        value = value.strip().lower()
        
        # Type-specific normalization
        if ioc_type in [IOCType.DOMAIN, IOCType.URL]:
            # Remove trailing dots, normalize protocol
            value = value.rstrip('.')
            if ioc_type == IOCType.URL:
                value = value.replace('hxxp', 'http')
                value = value.replace('[.]', '.')
                value = value.replace('[:]', ':')
        
        elif ioc_type == IOCType.IP_ADDRESS:
            # Remove brackets used for defanging
            value = value.replace('[', '').replace(']', '')
            value = value.replace('(', '').replace(')', '')
        
        elif ioc_type in [IOCType.FILE_HASH_MD5, IOCType.FILE_HASH_SHA1, IOCType.FILE_HASH_SHA256]:
            # Ensure lowercase hex
            value = value.lower()
        
        return value


class IPEnrichment(BaseModel):
    """
    IP address enrichment data.
    
    Stores geolocation, ASN, and reputation data for IPs.
    """
    
    __tablename__ = "ip_enrichments"
    
    # IP Address
    ip_address: Mapped[str] = mapped_column(
        String(45),  # IPv6 length
        nullable=False,
        unique=True,
        index=True
    )
    
    # Geolocation
    country_code: Mapped[Optional[str]] = mapped_column(
        String(2),
        nullable=True,
        index=True
    )
    country_name: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    city: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    latitude: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    longitude: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    
    # Network Info
    asn: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True,
        index=True
    )
    asn_org: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    isp: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Classification
    is_vpn: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    is_tor: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    is_proxy: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    is_datacenter: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    is_scanner: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    
    # Reputation
    reputation_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False
    )
    
    # Last Enriched
    enriched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    
    # Source Data
    raw_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )


class DomainEnrichment(BaseModel):
    """
    Domain enrichment data.
    
    Stores WHOIS, DNS, and reputation data for domains.
    """
    
    __tablename__ = "domain_enrichments"
    
    # Domain
    domain: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        unique=True,
        index=True
    )
    
    # WHOIS Data
    registrar: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    registrant_org: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    creation_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    expiration_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    updated_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # DNS Records
    dns_a: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    dns_mx: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    dns_ns: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    dns_txt: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Classification
    is_parked: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    is_dga: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    is_newly_registered: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    
    # Reputation
    reputation_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False
    )
    category: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    
    # Last Enriched
    enriched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    
    # Source Data
    raw_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )


class FileHashEnrichment(BaseModel):
    """
    File hash enrichment data.
    
    Stores malware analysis results for file hashes.
    """
    
    __tablename__ = "file_hash_enrichments"
    
    # Hash Values
    sha256: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        unique=True,
        index=True
    )
    sha1: Mapped[Optional[str]] = mapped_column(
        String(40),
        nullable=True,
        index=True
    )
    md5: Mapped[Optional[str]] = mapped_column(
        String(32),
        nullable=True,
        index=True
    )
    
    # File Metadata
    file_name: Mapped[Optional[str]] = mapped_column(
        String(500),
        nullable=True
    )
    file_size: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True
    )
    file_type: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    magic: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Malware Analysis
    is_malicious: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    malware_family: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True,
        index=True
    )
    malware_type: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    
    # AV Detection
    av_detection_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    av_total_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    av_results: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Sandbox Analysis
    sandbox_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    sandbox_results: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Signatures
    yara_matches: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Timestamps
    first_submission: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    last_analysis: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    enriched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    
    # Source Data
    raw_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )


# Import Threat for relationship
from app.models.threat import Threat
