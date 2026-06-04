"""
User Schemas
============
Pydantic schemas for user-related API operations.

Purpose:
- Request/response validation
- API documentation
- Data serialization
"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from enum import Enum

from pydantic import BaseModel, Field, EmailStr, ConfigDict, field_validator
import re


# ===================
# Enums (matching models)
# ===================

class UserRole(str, Enum):
    ADMIN = "admin"
    SOC_ANALYST = "soc_analyst"
    SECURITY_ENGINEER = "security_engineer"
    VIEWER = "viewer"
    API_USER = "api_user"


class UserStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    PENDING_VERIFICATION = "pending_verification"


# ===================
# Base Schemas
# ===================

class UserBase(BaseModel):
    """Base user schema with common fields."""
    
    email: EmailStr = Field(..., description="User email address")
    full_name: str = Field(..., min_length=1, max_length=255, description="User's full name")
    department: Optional[str] = Field(None, max_length=100)
    title: Optional[str] = Field(None, max_length=100)


# ===================
# Request Schemas
# ===================

class UserCreate(UserBase):
    """Schema for creating a new user."""
    
    password: str = Field(
        ...,
        min_length=8,
        max_length=128,
        description="User password (min 8 chars, must include uppercase, lowercase, number, special char)"
    )
    role: UserRole = Field(default=UserRole.VIEWER)
    
    @field_validator('password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        """Validate password meets security requirements."""
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v


class UserUpdate(BaseModel):
    """Schema for updating user profile."""
    
    full_name: Optional[str] = Field(None, min_length=1, max_length=255)
    department: Optional[str] = Field(None, max_length=100)
    title: Optional[str] = Field(None, max_length=100)
    avatar_url: Optional[str] = Field(None, max_length=500)
    preferences: Optional[Dict[str, Any]] = None


class UserUpdateAdmin(UserUpdate):
    """Schema for admin user updates."""
    
    email: Optional[EmailStr] = None
    role: Optional[UserRole] = None
    status: Optional[UserStatus] = None
    permissions: Optional[List[str]] = None


class PasswordChange(BaseModel):
    """Schema for password change request."""
    
    current_password: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)
    
    @field_validator('new_password')
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        """Validate new password meets security requirements."""
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v


class PasswordReset(BaseModel):
    """Schema for password reset request."""
    
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    """Schema for confirming password reset."""
    
    token: str = Field(..., min_length=1)
    new_password: str = Field(..., min_length=8, max_length=128)


# ===================
# Response Schemas
# ===================

class UserResponse(UserBase):
    """Schema for user response."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    role: UserRole
    status: UserStatus
    is_verified: bool
    mfa_enabled: bool
    last_login_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    
    avatar_url: Optional[str] = None
    preferences: Optional[Dict[str, Any]] = None


class UserListResponse(BaseModel):
    """Schema for paginated user list."""
    
    users: List[UserResponse]
    total: int
    page: int
    page_size: int
    pages: int


class UserProfileResponse(UserResponse):
    """Extended user profile response."""
    
    permissions: List[str] = []


# ===================
# Authentication Schemas
# ===================

class LoginRequest(BaseModel):
    """Schema for login request."""
    
    email: EmailStr
    password: str = Field(..., min_length=1)
    remember_me: bool = False


class LoginResponse(BaseModel):
    """Schema for login response."""
    
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int  # seconds until access token expires
    user: UserResponse


class RefreshTokenRequest(BaseModel):
    """Schema for token refresh request."""
    
    refresh_token: str


class TokenResponse(BaseModel):
    """Schema for token-only response."""
    
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class MFASetupResponse(BaseModel):
    """Schema for MFA setup response."""
    
    secret: str
    provisioning_uri: str
    backup_codes: List[str]


class MFAVerifyRequest(BaseModel):
    """Schema for MFA verification."""
    
    code: str = Field(..., min_length=6, max_length=6, pattern=r'^\d{6}$')


# ===================
# API Key Schemas
# ===================

class APIKeyCreate(BaseModel):
    """Schema for creating an API key."""
    
    name: str = Field(..., min_length=1, max_length=100)
    scopes: Optional[List[str]] = None
    expires_in_days: Optional[int] = Field(None, ge=1, le=365)


class APIKeyResponse(BaseModel):
    """Schema for API key response (creation only shows full key)."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    name: str
    key_prefix: str
    scopes: List[str]
    is_active: bool
    expires_at: Optional[datetime]
    last_used_at: Optional[datetime]
    usage_count: int
    created_at: datetime


class APIKeyCreateResponse(APIKeyResponse):
    """Schema for API key creation response (includes full key)."""
    
    api_key: str  # Only shown once during creation


class APIKeyListResponse(BaseModel):
    """Schema for API key list."""
    
    api_keys: List[APIKeyResponse]
    total: int


# ===================
# Session Schemas
# ===================

class SessionResponse(BaseModel):
    """Schema for user session."""
    
    model_config = ConfigDict(from_attributes=True)
    
    id: str
    ip_address: str
    user_agent: Optional[str]
    device_info: Optional[Dict[str, Any]]
    is_active: bool
    created_at: datetime
    expires_at: datetime


class SessionListResponse(BaseModel):
    """Schema for session list."""
    
    sessions: List[SessionResponse]
    current_session_id: Optional[str]
