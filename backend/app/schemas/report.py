"""
Report Schemas
==============
Pydantic schemas for report generation API operations.
"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum

from pydantic import BaseModel, Field, ConfigDict


# ===================
# Enums
# ===================

class ReportType(str, Enum):
    EXECUTIVE_SUMMARY = "executive_summary"
    THREAT_LANDSCAPE = "threat_landscape"
    INCIDENT_REPORT = "incident_report"
    VULNERABILITY_ASSESSMENT = "vulnerability_assessment"
    IOC_REPORT = "ioc_report"
    DAILY_DIGEST = "daily_digest"
    WEEKLY_SUMMARY = "weekly_summary"
    MONTHLY_ANALYSIS = "monthly_analysis"
    CUSTOM = "custom"


class ReportFormat(str, Enum):
    PDF = "pdf"
    HTML = "html"
    MARKDOWN = "markdown"
    JSON = "json"
    DOCX = "docx"


class ReportStatus(str, Enum):
    PENDING = "pending"
    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


# ===================
# Request Schemas
# ===================

class ReportGenerateRequest(BaseModel):
    """Schema for report generation request."""
    
    title: str = Field(..., min_length=1, max_length=500)
    description: Optional[str] = None
    report_type: ReportType
    format: ReportFormat = ReportFormat.PDF
    
    # Time period
    period_start: Optional[datetime] = None
    period_end: Optional[datetime] = None
    
    # Content filters
    threat_ids: Optional[List[str]] = None
    incident_ids: Optional[List[str]] = None
    cve_ids: Optional[List[str]] = None
    
    # Generation options
    include_executive_summary: bool = True
    include_technical_details: bool = True
    include_recommendations: bool = True
    include_ioc_list: bool = True
    include_charts: bool = True
    
    # Custom sections
    custom_sections: Optional[List[Dict[str, Any]]] = None
    
    # Template
    template_id: Optional[str] = None
    
    # Access control
    is_public: bool = False
    access_groups: Optional[List[str]] = None
    
    tags: Optional[List[str]] = []


class ReportUpdateRequest(BaseModel):
    """Schema for updating report metadata."""
    
    title: Optional[str] = Field(None, min_length=1, max_length=500)
    description: Optional[str] = None
    is_public: Optional[bool] = None
    access_groups: Optional[List[str]] = None
    tags: Optional[List[str]] = None


class ReportSearchRequest(BaseModel):
    """Schema for report search."""
    
    query: Optional[str] = None
    report_type: Optional[List[ReportType]] = None
    status: Optional[List[ReportStatus]] = None
    format: Optional[List[ReportFormat]] = None
    created_by: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    tags: Optional[List[str]] = None
    page: int = Field(default=1, ge=1)
    page_size: int = Field(default=20, ge=1, le=100)
    sort_by: str = Field(default="created_at")
    sort_order: str = Field(default="desc")


# ===================
# Response Schemas
# ===================

class ReportResponse(BaseModel):
    """Schema for report response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    title: str
    description: Optional[str] = None
    report_type: ReportType
    format: ReportFormat
    status: ReportStatus
    
    # Time period
    period_start: Optional[datetime] = None
    period_end: Optional[datetime] = None
    
    # Generation info
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    generation_time_seconds: Optional[float] = None
    error_message: Optional[str] = None
    
    # AI info
    ai_model: Optional[str] = None
    ai_tokens_used: Optional[int] = None
    
    # File info
    file_path: Optional[str] = None
    file_size: Optional[int] = None
    
    # Related entities
    related_threats: Optional[List[str]] = None
    related_incidents: Optional[List[str]] = None
    related_cves: Optional[List[str]] = None
    
    # Access
    created_by: Optional[str] = None
    is_public: bool = False
    view_count: int = 0
    download_count: int = 0
    
    tags: List[str] = []
    
    created_at: datetime
    updated_at: datetime


class ReportDetailResponse(ReportResponse):
    """Detailed report response with content."""
    
    content_markdown: Optional[str] = None
    content_html: Optional[str] = None
    content_json: Optional[Dict[str, Any]] = None
    parameters: Optional[Dict[str, Any]] = None


class ReportListResponse(BaseModel):
    """Schema for paginated report list."""
    
    reports: List[ReportResponse]
    total: int
    page: int
    page_size: int
    pages: int


class ReportDownloadResponse(BaseModel):
    """Schema for report download response."""
    
    report_id: str
    download_url: str
    expires_at: datetime
    file_name: str
    file_size: int
    format: ReportFormat


# ===================
# Template Schemas
# ===================

class ReportTemplateCreate(BaseModel):
    """Schema for creating a report template."""
    
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    report_type: ReportType
    template_markdown: str
    template_css: Optional[str] = None
    system_prompt: Optional[str] = None
    generation_prompt: Optional[str] = None
    sections: Optional[Dict[str, Any]] = None


class ReportTemplateUpdate(BaseModel):
    """Schema for updating a report template."""
    
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = None
    template_markdown: Optional[str] = None
    template_css: Optional[str] = None
    system_prompt: Optional[str] = None
    generation_prompt: Optional[str] = None
    sections: Optional[Dict[str, Any]] = None
    is_active: Optional[bool] = None


class ReportTemplateResponse(BaseModel):
    """Schema for report template response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    name: str
    description: Optional[str] = None
    report_type: ReportType
    is_active: bool
    is_default: bool
    times_used: int
    created_at: datetime
    updated_at: datetime


class ReportTemplateDetailResponse(ReportTemplateResponse):
    """Detailed template response."""
    
    template_markdown: str
    template_css: Optional[str] = None
    system_prompt: Optional[str] = None
    generation_prompt: Optional[str] = None
    sections: Optional[Dict[str, Any]] = None


class ReportTemplateListResponse(BaseModel):
    """Schema for template list."""
    
    templates: List[ReportTemplateResponse]
    total: int


# ===================
# Scheduled Report Schemas
# ===================

class ScheduledReportCreate(BaseModel):
    """Schema for creating a scheduled report."""
    
    name: str = Field(..., min_length=1, max_length=255)
    report_type: ReportType
    template_id: Optional[str] = None
    schedule_cron: str = Field(..., description="Cron expression for scheduling")
    parameters: Optional[Dict[str, Any]] = None
    recipients: Optional[List[str]] = None


class ScheduledReportUpdate(BaseModel):
    """Schema for updating a scheduled report."""
    
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    schedule_cron: Optional[str] = None
    parameters: Optional[Dict[str, Any]] = None
    recipients: Optional[List[str]] = None
    is_enabled: Optional[bool] = None


class ScheduledReportResponse(BaseModel):
    """Schema for scheduled report response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    name: str
    report_type: ReportType
    template_id: Optional[str] = None
    schedule_cron: str
    parameters: Optional[Dict[str, Any]] = None
    recipients: Optional[List[str]] = None
    is_enabled: bool
    last_run_at: Optional[datetime] = None
    last_run_status: Optional[str] = None
    next_run_at: Optional[datetime] = None
    created_by: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class ScheduledReportListResponse(BaseModel):
    """Schema for scheduled report list."""
    
    scheduled_reports: List[ScheduledReportResponse]
    total: int
