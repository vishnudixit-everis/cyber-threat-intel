"""
Threat Schemas
==============
Pydantic schemas for threat intelligence API operations.
"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum

from pydantic import BaseModel, Field, ConfigDict, HttpUrl


# ===================
# Enums
# ===================

class ThreatSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "info"


class ThreatCategory(str, Enum):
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
    NEW = "new"
    ANALYZING = "analyzing"
    ANALYZED = "analyzed"
    VERIFIED = "verified"
    FALSE_POSITIVE = "false_positive"
    ARCHIVED = "archived"


class ThreatFeedType(str, Enum):
    RSS = "rss"
    API = "api"
    CSV = "csv"
    STIX = "stix"
    TAXII = "taxii"
    JSON = "json"
    CUSTOM = "custom"


# ===================
# Base Schemas
# ===================

class ThreatBase(BaseModel):
    """Base threat schema."""
    
    title: str = Field(..., min_length=1, max_length=500)
    description: str = Field(..., min_length=1)
    severity: ThreatSeverity = Field(default=ThreatSeverity.MEDIUM)
    category: ThreatCategory = Field(default=ThreatCategory.OTHER)


# ===================
# Request Schemas
# ===================

class ThreatCreate(ThreatBase):
    """Schema for creating a threat."""
    
    source_url: Optional[str] = Field(None, max_length=2000)
    source_name: Optional[str] = Field(None, max_length=255)
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = []
    raw_data: Optional[Dict[str, Any]] = None


class ThreatUpdate(BaseModel):
    """Schema for updating a threat."""
    
    title: Optional[str] = Field(None, min_length=1, max_length=500)
    description: Optional[str] = None
    severity: Optional[ThreatSeverity] = None
    category: Optional[ThreatCategory] = None
    status: Optional[ThreatStatus] = None
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None


class ThreatAnalysisRequest(BaseModel):
    """Schema for requesting AI threat analysis."""
    
    threat_id: str
    analysis_depth: str = Field(default="standard")  # quick, standard, deep
    include_recommendations: bool = True
    include_mitre_mapping: bool = True


class ThreatSearchRequest(BaseModel):
    """Schema for threat search."""
    
    query: Optional[str] = None
    severity: Optional[List[ThreatSeverity]] = None
    category: Optional[List[ThreatCategory]] = None
    status: Optional[List[ThreatStatus]] = None
    tags: Optional[List[str]] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    min_risk_score: Optional[float] = Field(None, ge=0, le=100)
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    sort_by: str = Field(default="created_at")
    sort_order: str = Field(default="desc")


# ===================
# Response Schemas
# ===================

class ThreatResponse(ThreatBase):
    """Schema for threat response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    status: ThreatStatus
    risk_score: float
    confidence_score: float
    
    source_feed_id: Optional[str] = None
    source_url: Optional[str] = None
    source_name: Optional[str] = None
    original_id: Optional[str] = None
    
    first_seen: datetime
    last_seen: datetime
    published_at: Optional[datetime] = None
    
    mitre_tactics: Optional[List[str]] = None
    mitre_techniques: Optional[List[str]] = None
    tags: List[str] = []
    
    ai_summary: Optional[str] = None
    ai_recommendations: Optional[List[str]] = None
    
    created_at: datetime
    updated_at: datetime


class ThreatDetailResponse(ThreatResponse):
    """Detailed threat response with AI analysis."""
    
    ai_analysis: Optional[Dict[str, Any]] = None
    raw_data: Optional[Dict[str, Any]] = None
    ioc_count: int = 0


class ThreatListResponse(BaseModel):
    """Schema for paginated threat list."""
    
    threats: List[ThreatResponse]
    total: int
    page: int
    page_size: int
    pages: int


class ThreatAnalysisResponse(BaseModel):
    """Schema for AI threat analysis result."""
    
    threat_id: str
    severity_assessment: Dict[str, Any]
    impact_analysis: str
    attack_vector: Optional[str] = None
    mitre_mapping: Optional[Dict[str, Any]] = None
    recommendations: List[str]
    related_threats: List[str] = []
    confidence: float
    analysis_timestamp: datetime


# ===================
# Threat Feed Schemas
# ===================

class ThreatFeedBase(BaseModel):
    """Base threat feed schema."""
    
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    feed_type: ThreatFeedType
    url: str = Field(..., max_length=2000)


class ThreatFeedCreate(ThreatFeedBase):
    """Schema for creating a threat feed."""
    
    auth_type: Optional[str] = None
    auth_config: Optional[Dict[str, Any]] = None
    fetch_interval_minutes: int = Field(default=60, ge=5, le=1440)
    parsing_config: Optional[Dict[str, Any]] = None
    reliability_score: int = Field(default=50, ge=0, le=100)


class ThreatFeedUpdate(BaseModel):
    """Schema for updating a threat feed."""
    
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    url: Optional[str] = None
    is_enabled: Optional[bool] = None
    fetch_interval_minutes: Optional[int] = Field(None, ge=5, le=1440)
    reliability_score: Optional[int] = Field(None, ge=0, le=100)


class ThreatFeedResponse(ThreatFeedBase):
    """Schema for threat feed response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    is_enabled: bool
    fetch_interval_minutes: int
    last_fetch_at: Optional[datetime] = None
    next_fetch_at: Optional[datetime] = None
    total_threats: int
    fetch_success_count: int
    fetch_error_count: int
    last_error: Optional[str] = None
    reliability_score: int
    created_at: datetime
    updated_at: datetime


class ThreatFeedListResponse(BaseModel):
    """Schema for threat feed list."""
    
    feeds: List[ThreatFeedResponse]
    total: int


# ===================
# Threat Statistics Schemas
# ===================

class ThreatStatsResponse(BaseModel):
    """Schema for threat statistics."""
    
    total_threats: int
    threats_by_severity: Dict[str, int]
    threats_by_category: Dict[str, int]
    threats_by_status: Dict[str, int]
    threats_last_24h: int
    threats_last_7d: int
    threats_last_30d: int
    avg_risk_score: float
    top_mitre_techniques: List[Dict[str, Any]]


class ThreatTrendResponse(BaseModel):
    """Schema for threat trend data."""
    
    date: datetime
    total: int
    critical: int
    high: int
    medium: int
    low: int
