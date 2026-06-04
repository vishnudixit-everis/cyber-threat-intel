"""
CVE (Common Vulnerabilities and Exposures) Model
=================================================
Models for vulnerability tracking and analysis.

Purpose:
- Store CVE data from NVD and other sources
- Track exploitability and EPSS scores
- Map to MITRE ATT&CK techniques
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

from app.db.base import BaseModel


class CVSSSeverity(str, Enum):
    """CVSS severity rating."""
    CRITICAL = "critical"  # 9.0-10.0
    HIGH = "high"          # 7.0-8.9
    MEDIUM = "medium"      # 4.0-6.9
    LOW = "low"            # 0.1-3.9
    NONE = "none"          # 0.0


class CVEStatus(str, Enum):
    """CVE tracking status."""
    NEW = "new"
    ANALYZING = "analyzing"
    ANALYZED = "analyzed"
    PATCHED = "patched"
    MITIGATED = "mitigated"
    ACCEPTED_RISK = "accepted_risk"
    NOT_AFFECTED = "not_affected"


class ExploitMaturity(str, Enum):
    """Exploit availability and maturity."""
    UNPROVEN = "unproven"
    POC = "poc"
    FUNCTIONAL = "functional"
    HIGH = "high"
    WEAPONIZED = "weaponized"


class CVE(BaseModel):
    """
    CVE (Common Vulnerabilities and Exposures) record.
    
    Stores vulnerability data with AI-enhanced analysis
    and MITRE ATT&CK mapping.
    """
    
    __tablename__ = "cves"
    
    # CVE Identifier
    cve_id: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        unique=True,
        index=True
    )
    
    # Basic Info
    title: Mapped[Optional[str]] = mapped_column(
        String(500),
        nullable=True
    )
    description: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    
    # CVSS Scores (v3.1)
    cvss_v3_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True,
        index=True
    )
    cvss_v3_vector: Mapped[Optional[str]] = mapped_column(
        String(200),
        nullable=True
    )
    cvss_v3_severity: Mapped[Optional[str]] = mapped_column(
        SQLEnum(CVSSSeverity, name="cvss_severity", create_type=False),
        nullable=True,
        index=True
    )
    
    # CVSS v2 (for older CVEs)
    cvss_v2_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    cvss_v2_vector: Mapped[Optional[str]] = mapped_column(
        String(200),
        nullable=True
    )
    
    # EPSS (Exploit Prediction Scoring System)
    epss_score: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True,
        index=True
    )
    epss_percentile: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    
    # Exploit Status
    exploit_maturity: Mapped[Optional[str]] = mapped_column(
        SQLEnum(ExploitMaturity, name="exploit_maturity", create_type=False),
        nullable=True
    )
    is_exploited_in_wild: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
        index=True
    )
    exploit_available: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    exploit_references: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # CISA KEV (Known Exploited Vulnerabilities)
    is_kev: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
        index=True
    )
    kev_due_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    kev_notes: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Affected Products (CPE)
    affected_products: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    affected_vendors: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # CWE (Common Weakness Enumeration)
    cwe_ids: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # MITRE ATT&CK Mapping
    mitre_techniques: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    mitre_tactics: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # References
    references: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    nvd_url: Mapped[Optional[str]] = mapped_column(
        String(500),
        nullable=True
    )
    
    # Tracking Status
    status: Mapped[str] = mapped_column(
        SQLEnum(CVEStatus, name="cve_status", create_type=False),
        default=CVEStatus.NEW,
        nullable=False,
        index=True
    )
    
    # Timestamps
    published_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True
    )
    modified_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # AI Analysis
    ai_summary: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    ai_risk_assessment: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    ai_recommendations: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Full-text Search
    search_vector: Mapped[Optional[str]] = mapped_column(
        TSVECTOR,
        nullable=True
    )
    
    # Tags
    tags: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # Raw Data
    raw_data: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_cves_severity_score", "cvss_v3_severity", "cvss_v3_score"),
        Index("ix_cves_published", "published_date"),
        Index("ix_cves_search", "search_vector", postgresql_using="gin"),
        Index("ix_cves_exploited", "is_exploited_in_wild", "is_kev"),
    )


class CVEPatch(BaseModel):
    """
    CVE patch/remediation information.
    """
    
    __tablename__ = "cve_patches"
    
    # Related CVE
    cve_id: Mapped[str] = mapped_column(
        ForeignKey("cves.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Patch Info
    vendor: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    product: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    version_fixed: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    
    # Patch Details
    patch_url: Mapped[Optional[str]] = mapped_column(
        String(2000),
        nullable=True
    )
    advisory_url: Mapped[Optional[str]] = mapped_column(
        String(2000),
        nullable=True
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Release Date
    release_date: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_patches_vendor_product", "vendor", "product"),
    )


class VulnerabilityAssessment(BaseModel):
    """
    Organization-specific vulnerability assessment.
    
    Tracks CVE impact and remediation status for an organization.
    """
    
    __tablename__ = "vulnerability_assessments"
    
    # Related CVE
    cve_id: Mapped[str] = mapped_column(
        ForeignKey("cves.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Assessment Details
    is_affected: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    impact_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False
    )
    likelihood_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False
    )
    risk_score: Mapped[float] = mapped_column(
        Float,
        default=0.0,
        nullable=False,
        index=True
    )
    
    # Affected Systems
    affected_systems: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    affected_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    
    # Status Tracking
    status: Mapped[str] = mapped_column(
        SQLEnum(CVEStatus, name="assessment_status", create_type=False),
        default=CVEStatus.NEW,
        nullable=False,
        index=True
    )
    
    # Remediation
    remediation_plan: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    remediation_deadline: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    remediated_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Assignee
    assigned_to: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Notes
    notes: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Timestamps
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False
    )
    
    # AI Recommendations
    ai_recommendations: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
