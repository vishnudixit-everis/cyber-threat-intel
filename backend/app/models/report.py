"""
Report Model
============
Threat intelligence report generation and storage.

Purpose:
- Store generated reports
- Track report types and templates
- Manage report scheduling
"""

from datetime import datetime, timezone
from typing import List, Optional
from enum import Enum

from sqlalchemy import (
    Column, String, Boolean, DateTime, Text, Integer,
    ForeignKey, Index, Float, Enum as SQLEnum, LargeBinary
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import BaseModel


class ReportType(str, Enum):
    """Types of intelligence reports."""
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
    """Report output formats."""
    PDF = "pdf"
    HTML = "html"
    MARKDOWN = "markdown"
    JSON = "json"
    DOCX = "docx"


class ReportStatus(str, Enum):
    """Report generation status."""
    PENDING = "pending"
    GENERATING = "generating"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class Report(BaseModel):
    """
    Intelligence report record.
    
    Stores AI-generated threat intelligence reports
    with various formats and templates.
    """
    
    __tablename__ = "reports"
    
    # Basic Info
    title: Mapped[str] = mapped_column(
        String(500),
        nullable=False,
        index=True
    )
    description: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Report Type
    report_type: Mapped[str] = mapped_column(
        SQLEnum(ReportType, name="report_type", create_type=False),
        nullable=False,
        index=True
    )
    format: Mapped[str] = mapped_column(
        SQLEnum(ReportFormat, name="report_format", create_type=False),
        default=ReportFormat.PDF,
        nullable=False
    )
    
    # Status
    status: Mapped[str] = mapped_column(
        SQLEnum(ReportStatus, name="report_status", create_type=False),
        default=ReportStatus.PENDING,
        nullable=False,
        index=True
    )
    error_message: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Content
    content_markdown: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    content_html: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    content_json: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # File Storage
    file_path: Mapped[Optional[str]] = mapped_column(
        String(1000),
        nullable=True
    )
    file_size: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True
    )
    
    # Generation Parameters
    parameters: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Time Period
    period_start: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    period_end: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Generation Timing
    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    generation_time_seconds: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    
    # AI Generation Info
    ai_model: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    ai_tokens_used: Mapped[Optional[int]] = mapped_column(
        Integer,
        nullable=True
    )
    ai_cost: Mapped[Optional[float]] = mapped_column(
        Float,
        nullable=True
    )
    
    # Related Entities
    related_threats: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    related_incidents: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    related_cves: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Access Control
    created_by: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True,
        index=True
    )
    is_public: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    access_groups: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Views/Downloads
    view_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    download_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    
    # Tags
    tags: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_reports_type_status", "report_type", "status"),
        Index("ix_reports_created_by", "created_by", "created_at"),
    )


class ReportTemplate(BaseModel):
    """
    Report template for consistent formatting.
    """
    
    __tablename__ = "report_templates"
    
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
    
    # Template Type
    report_type: Mapped[str] = mapped_column(
        SQLEnum(ReportType, name="template_type", create_type=False),
        nullable=False,
        index=True
    )
    
    # Template Content
    template_markdown: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )
    template_css: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # AI Prompts
    system_prompt: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    generation_prompt: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    
    # Sections
    sections: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Status
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    is_default: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    
    # Usage Stats
    times_used: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )


class ScheduledReport(BaseModel):
    """
    Scheduled report configuration.
    """
    
    __tablename__ = "scheduled_reports"
    
    # Basic Info
    name: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    
    # Template
    template_id: Mapped[Optional[str]] = mapped_column(
        ForeignKey("report_templates.id"),
        nullable=True
    )
    report_type: Mapped[str] = mapped_column(
        SQLEnum(ReportType, name="scheduled_type", create_type=False),
        nullable=False
    )
    
    # Schedule (cron expression)
    schedule_cron: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )
    
    # Parameters
    parameters: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Recipients
    recipients: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        nullable=True
    )
    
    # Status
    is_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    
    # Last Run
    last_run_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    last_run_status: Mapped[Optional[str]] = mapped_column(
        String(50),
        nullable=True
    )
    next_run_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Created By
    created_by: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True
    )
