"""
Database Models
===============
Export all SQLAlchemy models for easy imports.
"""

from app.db.base import Base, BaseModel, SoftDeleteModel, TimestampMixin, SoftDeleteMixin

from app.models.user import (
    User,
    UserRole,
    UserStatus,
    APIKey,
    UserSession,
)

from app.models.threat import (
    Threat,
    ThreatSeverity,
    ThreatCategory,
    ThreatStatus,
    ThreatFeed,
    ThreatFeedType,
    ThreatRelationship,
    ThreatActor,
)

from app.models.ioc import (
    IOC,
    IOCType,
    IOCStatus,
    IOCConfidence,
    IPEnrichment,
    DomainEnrichment,
    FileHashEnrichment,
)

from app.models.cve import (
    CVE,
    CVSSSeverity,
    CVEStatus,
    ExploitMaturity,
    CVEPatch,
    VulnerabilityAssessment,
)

from app.models.incident import (
    Incident,
    IncidentSeverity,
    IncidentStatus,
    IncidentCategory,
    IncidentTimelineEvent,
    IncidentPlaybook,
)

from app.models.report import (
    Report,
    ReportType,
    ReportFormat,
    ReportStatus,
    ReportTemplate,
    ScheduledReport,
)

from app.models.audit import (
    AuditLog,
    AuditEventType,
    AuditOutcome,
    AgentActivityLog,
    ChatHistory,
    EmbeddingMetadata,
)

__all__ = [
    # Base
    "Base",
    "BaseModel",
    "SoftDeleteModel",
    "TimestampMixin",
    "SoftDeleteMixin",
    # User
    "User",
    "UserRole",
    "UserStatus",
    "APIKey",
    "UserSession",
    # Threat
    "Threat",
    "ThreatSeverity",
    "ThreatCategory",
    "ThreatStatus",
    "ThreatFeed",
    "ThreatFeedType",
    "ThreatRelationship",
    "ThreatActor",
    # IOC
    "IOC",
    "IOCType",
    "IOCStatus",
    "IOCConfidence",
    "IPEnrichment",
    "DomainEnrichment",
    "FileHashEnrichment",
    # CVE
    "CVE",
    "CVSSSeverity",
    "CVEStatus",
    "ExploitMaturity",
    "CVEPatch",
    "VulnerabilityAssessment",
    # Incident
    "Incident",
    "IncidentSeverity",
    "IncidentStatus",
    "IncidentCategory",
    "IncidentTimelineEvent",
    "IncidentPlaybook",
    # Report
    "Report",
    "ReportType",
    "ReportFormat",
    "ReportStatus",
    "ReportTemplate",
    "ScheduledReport",
    # Audit
    "AuditLog",
    "AuditEventType",
    "AuditOutcome",
    "AgentActivityLog",
    "ChatHistory",
    "EmbeddingMetadata",
]
