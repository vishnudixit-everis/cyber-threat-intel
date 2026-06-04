"""
IOC (Indicators of Compromise) Schemas
======================================
Pydantic schemas for IOC API operations.
"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum

from pydantic import BaseModel, Field, ConfigDict, field_validator
import re


# ===================
# Enums
# ===================

class IOCType(str, Enum):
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
    ACTIVE = "active"
    INACTIVE = "inactive"
    EXPIRED = "expired"
    WHITELISTED = "whitelisted"
    FALSE_POSITIVE = "false_positive"
    INVESTIGATING = "investigating"


class IOCConfidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


# ===================
# Base Schemas
# ===================

class IOCBase(BaseModel):
    """Base IOC schema."""
    
    value: str = Field(..., min_length=1, max_length=2000)
    ioc_type: IOCType


# ===================
# Request Schemas
# ===================

class IOCCreate(IOCBase):
    """Schema for creating an IOC."""
    
    threat_id: Optional[str] = None
    source: Optional[str] = Field(None, max_length=255)
    source_url: Optional[str] = Field(None, max_length=2000)
    context: Optional[str] = None
    description: Optional[str] = None
    confidence: IOCConfidence = IOCConfidence.UNKNOWN
    tags: Optional[List[str]] = []
    mitre_techniques: Optional[List[str]] = None
    
    @field_validator('value')
    @classmethod
    def validate_ioc_value(cls, v: str, info) -> str:
        """Basic validation for IOC values."""
        v = v.strip()
        # More specific validation can be done based on type
        return v


class IOCBulkCreate(BaseModel):
    """Schema for bulk IOC creation."""
    
    iocs: List[IOCCreate] = Field(..., min_length=1, max_length=1000)
    threat_id: Optional[str] = None
    source: Optional[str] = None


class IOCUpdate(BaseModel):
    """Schema for updating an IOC."""
    
    status: Optional[IOCStatus] = None
    confidence: Optional[IOCConfidence] = None
    description: Optional[str] = None
    tags: Optional[List[str]] = None
    expires_at: Optional[datetime] = None


class IOCSearchRequest(BaseModel):
    """Schema for IOC search."""
    
    query: Optional[str] = None
    ioc_type: Optional[List[IOCType]] = None
    status: Optional[List[IOCStatus]] = None
    confidence: Optional[List[IOCConfidence]] = None
    tags: Optional[List[str]] = None
    threat_id: Optional[str] = None
    min_score: Optional[float] = Field(None, ge=0, le=100)
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    sort_by: str = Field(default="created_at")
    sort_order: str = Field(default="desc")


class IOCLookupRequest(BaseModel):
    """Schema for IOC lookup."""
    
    value: str = Field(..., min_length=1)
    enrich: bool = Field(default=True)


class IOCCorrelationRequest(BaseModel):
    """Schema for IOC correlation request."""
    
    ioc_ids: List[str] = Field(..., min_length=1)
    correlation_type: str = Field(default="all")  # all, network, file, behavior
    include_related_threats: bool = True


# ===================
# Response Schemas
# ===================

class IOCResponse(IOCBase):
    """Schema for IOC response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    normalized_value: str
    status: IOCStatus
    confidence: IOCConfidence
    maliciousness_score: float
    
    threat_id: Optional[str] = None
    source: Optional[str] = None
    source_url: Optional[str] = None
    context: Optional[str] = None
    description: Optional[str] = None
    
    first_seen: datetime
    last_seen: datetime
    expires_at: Optional[datetime] = None
    sightings: int
    
    tags: List[str] = []
    mitre_techniques: Optional[List[str]] = None
    
    created_at: datetime
    updated_at: datetime


class IOCDetailResponse(IOCResponse):
    """Detailed IOC response with enrichment."""
    
    enrichment: Optional[Dict[str, Any]] = None


class IOCListResponse(BaseModel):
    """Schema for paginated IOC list."""
    
    iocs: List[IOCResponse]
    total: int
    page: int
    page_size: int
    pages: int


class IOCBulkCreateResponse(BaseModel):
    """Schema for bulk IOC creation response."""
    
    created: int
    duplicates: int
    errors: int
    ioc_ids: List[str]
    error_details: Optional[List[Dict[str, Any]]] = None


# ===================
# Enrichment Response Schemas
# ===================

class IPEnrichmentResponse(BaseModel):
    """Schema for IP enrichment data."""
    
    model_config = ConfigDict(from_attributes=True)
    
    ip_address: str
    
    # Geolocation
    country_code: Optional[str] = None
    country_name: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    
    # Network
    asn: Optional[int] = None
    asn_org: Optional[str] = None
    isp: Optional[str] = None
    
    # Classification
    is_vpn: bool = False
    is_tor: bool = False
    is_proxy: bool = False
    is_datacenter: bool = False
    is_scanner: bool = False
    
    # Reputation
    reputation_score: float = 0.0
    
    enriched_at: datetime


class DomainEnrichmentResponse(BaseModel):
    """Schema for domain enrichment data."""
    
    model_config = ConfigDict(from_attributes=True)
    
    domain: str
    
    # WHOIS
    registrar: Optional[str] = None
    registrant_org: Optional[str] = None
    creation_date: Optional[datetime] = None
    expiration_date: Optional[datetime] = None
    
    # DNS
    dns_a: Optional[List[str]] = None
    dns_mx: Optional[List[str]] = None
    dns_ns: Optional[List[str]] = None
    
    # Classification
    is_parked: bool = False
    is_dga: bool = False
    is_newly_registered: bool = False
    
    # Reputation
    reputation_score: float = 0.0
    category: Optional[str] = None
    
    enriched_at: datetime


class FileHashEnrichmentResponse(BaseModel):
    """Schema for file hash enrichment data."""
    
    model_config = ConfigDict(from_attributes=True)
    
    sha256: str
    sha1: Optional[str] = None
    md5: Optional[str] = None
    
    # File Info
    file_name: Optional[str] = None
    file_size: Optional[int] = None
    file_type: Optional[str] = None
    
    # Malware Analysis
    is_malicious: bool = False
    malware_family: Optional[str] = None
    malware_type: Optional[str] = None
    
    # AV Detection
    av_detection_count: int = 0
    av_total_count: int = 0
    
    # Sandbox
    sandbox_score: Optional[float] = None
    
    # Signatures
    yara_matches: Optional[List[str]] = None
    
    enriched_at: datetime


class IOCEnrichmentResponse(BaseModel):
    """Combined IOC enrichment response."""
    
    ioc_id: str
    ioc_type: IOCType
    value: str
    
    # Type-specific enrichment
    ip_enrichment: Optional[IPEnrichmentResponse] = None
    domain_enrichment: Optional[DomainEnrichmentResponse] = None
    file_hash_enrichment: Optional[FileHashEnrichmentResponse] = None
    
    # General
    related_iocs: Optional[List[str]] = None
    related_threats: Optional[List[str]] = None
    
    overall_risk_score: float
    enrichment_timestamp: datetime


# ===================
# Correlation Response Schemas
# ===================

class IOCCorrelationResult(BaseModel):
    """Schema for IOC correlation result."""
    
    source_ioc_id: str
    target_ioc_id: str
    correlation_type: str
    correlation_score: float
    evidence: Optional[Dict[str, Any]] = None


class IOCCorrelationResponse(BaseModel):
    """Schema for IOC correlation response."""
    
    correlations: List[IOCCorrelationResult]
    related_threats: List[str]
    graph_data: Optional[Dict[str, Any]] = None
    analysis_timestamp: datetime


# ===================
# Statistics Schemas
# ===================

class IOCStatsResponse(BaseModel):
    """Schema for IOC statistics."""
    
    total_iocs: int
    iocs_by_type: Dict[str, int]
    iocs_by_status: Dict[str, int]
    iocs_by_confidence: Dict[str, int]
    iocs_last_24h: int
    iocs_last_7d: int
    avg_maliciousness_score: float
    top_sources: List[Dict[str, Any]]
