"""
Database Base Module
====================
SQLAlchemy base model and common functionality.

Purpose:
- Define base model with common columns
- Implement soft delete functionality
- Provide timestamp mixins
- Define common table conventions
"""

from datetime import datetime, timezone
from typing import Any, Dict, Optional
from uuid import uuid4

from sqlalchemy import Column, DateTime, Boolean, String, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.ext.declarative import declared_attr
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """
    Base class for all SQLAlchemy models.
    
    Provides:
    - Automatic table naming
    - Common column definitions
    - Serialization utilities
    """
    
    @declared_attr.directive
    def __tablename__(cls) -> str:
        """
        Generate table name from class name.
        
        Example: ThreatIndicator -> threat_indicators
        """
        import re
        # Convert CamelCase to snake_case and pluralize
        name = re.sub('(.)([A-Z][a-z]+)', r'\1_\2', cls.__name__)
        name = re.sub('([a-z0-9])([A-Z])', r'\1_\2', name).lower()
        # Simple pluralization
        if name.endswith('y'):
            return name[:-1] + 'ies'
        elif name.endswith('s') or name.endswith('x'):
            return name + 'es'
        return name + 's'
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert model to dictionary."""
        return {
            column.name: getattr(self, column.name)
            for column in self.__table__.columns
        }


class TimestampMixin:
    """
    Mixin for automatic timestamp management.
    
    Adds created_at and updated_at columns with automatic updates.
    """
    
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True
    )
    
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False
    )


class SoftDeleteMixin:
    """
    Mixin for soft delete functionality.
    
    Instead of deleting records, marks them as deleted.
    Useful for audit trails and data recovery.
    """
    
    is_deleted: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False,
        index=True
    )
    
    deleted_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    deleted_by: Mapped[Optional[str]] = mapped_column(
        String(36),
        nullable=True
    )
    
    def soft_delete(self, deleted_by: Optional[str] = None) -> None:
        """Mark record as deleted."""
        self.is_deleted = True
        self.deleted_at = datetime.now(timezone.utc)
        self.deleted_by = deleted_by
    
    def restore(self) -> None:
        """Restore a soft-deleted record."""
        self.is_deleted = False
        self.deleted_at = None
        self.deleted_by = None


class UUIDMixin:
    """
    Mixin for UUID primary key.
    
    Uses PostgreSQL UUID type for globally unique identifiers.
    """
    
    id: Mapped[str] = mapped_column(
        UUID(as_uuid=False),
        primary_key=True,
        default=lambda: str(uuid4()),
        server_default=text("gen_random_uuid()::text")
    )


class BaseModel(Base, UUIDMixin, TimestampMixin):
    """
    Abstract base model combining common mixins.
    
    Use this as the base for most database models:
    
        class Threat(BaseModel):
            name = Column(String)
            severity = Column(Integer)
    """
    
    __abstract__ = True


class SoftDeleteModel(BaseModel, SoftDeleteMixin):
    """
    Abstract base model with soft delete support.
    
    Use for models that should never be hard deleted:
    
        class AuditLog(SoftDeleteModel):
            action = Column(String)
            user_id = Column(String)
    """
    
    __abstract__ = True


# ===================
# Column Type Helpers
# ===================

def uuid_column(primary_key: bool = False, **kwargs) -> Column:
    """Create a UUID column with sensible defaults."""
    return Column(
        UUID(as_uuid=False),
        primary_key=primary_key,
        default=lambda: str(uuid4()) if primary_key else None,
        **kwargs
    )


def timestamp_column(default_now: bool = True, **kwargs) -> Column:
    """Create a timestamp column with timezone support."""
    return Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc) if default_now else None,
        **kwargs
    )
