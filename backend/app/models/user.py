"""
User Model
==========
User management with role-based access control.

Purpose:
- User authentication data
- Role and permission management
- Profile information
- API key management
"""

from datetime import datetime, timezone
from typing import List, Optional
from enum import Enum

from sqlalchemy import (
    Column, String, Boolean, DateTime, Text,
    Enum as SQLEnum, Integer, ForeignKey, Index
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import BaseModel, SoftDeleteModel


class UserRole(str, Enum):
    """User role enumeration."""
    ADMIN = "admin"
    SOC_ANALYST = "soc_analyst"
    SECURITY_ENGINEER = "security_engineer"
    VIEWER = "viewer"
    API_USER = "api_user"


class UserStatus(str, Enum):
    """User account status."""
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    PENDING_VERIFICATION = "pending_verification"


class User(SoftDeleteModel):
    """
    User account model.
    
    Stores user authentication data, profile information,
    and access control settings.
    """
    
    __tablename__ = "users"
    
    # Authentication
    email: Mapped[str] = mapped_column(
        String(255),
        unique=True,
        nullable=False,
        index=True
    )
    hashed_password: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    
    # Profile
    full_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    avatar_url: Mapped[Optional[str]] = mapped_column(
        String(500),
        nullable=True
    )
    department: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    title: Mapped[Optional[str]] = mapped_column(
        String(100),
        nullable=True
    )
    
    # Access Control
    role: Mapped[str] = mapped_column(
        SQLEnum(UserRole, name="user_role", create_type=False),
        default=UserRole.VIEWER,
        nullable=False
    )
    permissions: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # Account Status
    status: Mapped[str] = mapped_column(
        SQLEnum(UserStatus, name="user_status", create_type=False),
        default=UserStatus.PENDING_VERIFICATION,
        nullable=False
    )
    is_verified: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    
    # Security
    failed_login_attempts: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    locked_until: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    last_login_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    last_login_ip: Mapped[Optional[str]] = mapped_column(
        String(45),  # IPv6 max length
        nullable=True
    )
    password_changed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # MFA
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean,
        default=False,
        nullable=False
    )
    mfa_secret: Mapped[Optional[str]] = mapped_column(
        String(255),
        nullable=True
    )
    
    # Preferences
    preferences: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        default=dict,
        nullable=True
    )
    
    # Relationships
    api_keys: Mapped[List["APIKey"]] = relationship(
        "APIKey",
        back_populates="user",
        cascade="all, delete-orphan"
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_users_role_status", "role", "status"),
        Index("ix_users_department", "department"),
    )
    
    def is_locked(self) -> bool:
        """Check if account is locked."""
        if self.locked_until is None:
            return False
        return datetime.now(timezone.utc) < self.locked_until
    
    def record_failed_login(self) -> None:
        """Record a failed login attempt."""
        self.failed_login_attempts += 1
        # Lock account after 5 failed attempts for 30 minutes
        if self.failed_login_attempts >= 5:
            from datetime import timedelta
            self.locked_until = datetime.now(timezone.utc) + timedelta(minutes=30)
    
    def record_successful_login(self, ip_address: str) -> None:
        """Record a successful login."""
        self.failed_login_attempts = 0
        self.locked_until = None
        self.last_login_at = datetime.now(timezone.utc)
        self.last_login_ip = ip_address


class APIKey(BaseModel):
    """
    API key model for programmatic access.
    """
    
    __tablename__ = "api_keys"
    
    # Key Data
    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False
    )
    key_hash: Mapped[str] = mapped_column(
        String(255),
        nullable=False
    )
    key_prefix: Mapped[str] = mapped_column(
        String(10),
        nullable=False,
        index=True
    )
    
    # Owner
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Access Control
    scopes: Mapped[Optional[List[str]]] = mapped_column(
        ARRAY(String),
        default=list,
        nullable=True
    )
    
    # Status
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    expires_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    last_used_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    usage_count: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False
    )
    
    # Relationship
    user: Mapped["User"] = relationship(
        "User",
        back_populates="api_keys"
    )
    
    def is_valid(self) -> bool:
        """Check if API key is valid."""
        if not self.is_active:
            return False
        if self.expires_at and datetime.now(timezone.utc) > self.expires_at:
            return False
        return True


class UserSession(BaseModel):
    """
    User session tracking for security monitoring.
    """
    
    __tablename__ = "user_sessions"
    
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )
    
    # Session Data
    token_jti: Mapped[str] = mapped_column(
        String(64),
        unique=True,
        nullable=False,
        index=True
    )
    refresh_token_jti: Mapped[Optional[str]] = mapped_column(
        String(64),
        unique=True,
        nullable=True
    )
    
    # Client Info
    ip_address: Mapped[str] = mapped_column(
        String(45),
        nullable=False
    )
    user_agent: Mapped[Optional[str]] = mapped_column(
        Text,
        nullable=True
    )
    device_info: Mapped[Optional[dict]] = mapped_column(
        JSONB,
        nullable=True
    )
    
    # Status
    is_active: Mapped[bool] = mapped_column(
        Boolean,
        default=True,
        nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False
    )
    revoked_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True),
        nullable=True
    )
    
    # Indexes
    __table_args__ = (
        Index("ix_sessions_user_active", "user_id", "is_active"),
        Index("ix_sessions_expires", "expires_at"),
    )
