"""
Security Module
===============
Comprehensive security utilities for authentication and authorization.

Purpose:
- JWT token generation and validation
- Password hashing with bcrypt
- Role-based access control
- Security headers middleware

Security Considerations:
- Use strong secrets (min 32 bytes)
- Implement token rotation
- Rate limit authentication endpoints
- Log all authentication events
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Optional, Dict, List
from enum import Enum
import secrets

from fastapi import HTTPException, Security, status, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

from app.core.config import get_settings

settings = get_settings()


# ===================
# Password Hashing
# ===================

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=12  # Secure default, can increase for more security
)


def hash_password(password: str) -> str:
    """
    Hash a password using bcrypt.
    
    Args:
        password: Plain text password
        
    Returns:
        Hashed password string
    """
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Verify a password against its hash.
    
    Args:
        plain_password: Plain text password to verify
        hashed_password: Stored password hash
        
    Returns:
        True if password matches, False otherwise
    """
    return pwd_context.verify(plain_password, hashed_password)


# ===================
# JWT Token Handling
# ===================

class TokenType(str, Enum):
    """Token types for different use cases."""
    ACCESS = "access"
    REFRESH = "refresh"
    RESET_PASSWORD = "reset_password"
    EMAIL_VERIFICATION = "email_verification"


class TokenPayload(BaseModel):
    """JWT token payload structure."""
    sub: str  # Subject (user ID)
    type: TokenType
    exp: datetime
    iat: datetime
    jti: str  # JWT ID for token tracking
    roles: List[str] = []
    permissions: List[str] = []


def create_access_token(
    subject: str,
    roles: List[str] = None,
    permissions: List[str] = None,
    expires_delta: Optional[timedelta] = None,
    additional_claims: Optional[Dict[str, Any]] = None
) -> str:
    """
    Create a new JWT access token.
    
    Args:
        subject: User identifier (usually user ID)
        roles: User roles for RBAC
        permissions: Specific permissions
        expires_delta: Custom expiration time
        additional_claims: Extra claims to include
        
    Returns:
        Encoded JWT token string
    """
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(
            minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
        )
    
    jti = secrets.token_urlsafe(32)
    
    to_encode = {
        "sub": str(subject),
        "type": TokenType.ACCESS.value,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": jti,
        "roles": roles or [],
        "permissions": permissions or []
    }
    
    if additional_claims:
        to_encode.update(additional_claims)
    
    encoded_jwt = jwt.encode(
        to_encode,
        settings.SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM
    )
    
    return encoded_jwt


def create_refresh_token(
    subject: str,
    expires_delta: Optional[timedelta] = None
) -> str:
    """
    Create a new JWT refresh token.
    
    Refresh tokens have longer expiration and limited claims.
    
    Args:
        subject: User identifier
        expires_delta: Custom expiration time
        
    Returns:
        Encoded JWT refresh token
    """
    if expires_delta:
        expire = datetime.now(timezone.utc) + expires_delta
    else:
        expire = datetime.now(timezone.utc) + timedelta(
            days=settings.REFRESH_TOKEN_EXPIRE_DAYS
        )
    
    jti = secrets.token_urlsafe(32)
    
    to_encode = {
        "sub": str(subject),
        "type": TokenType.REFRESH.value,
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": jti
    }
    
    encoded_jwt = jwt.encode(
        to_encode,
        settings.SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM
    )
    
    return encoded_jwt


def decode_token(token: str) -> TokenPayload:
    """
    Decode and validate a JWT token.
    
    Args:
        token: JWT token string
        
    Returns:
        TokenPayload with decoded claims
        
    Raises:
        HTTPException: If token is invalid or expired
    """
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY.get_secret_value(),
            algorithms=[settings.JWT_ALGORITHM]
        )
        
        return TokenPayload(
            sub=payload["sub"],
            type=TokenType(payload.get("type", "access")),
            exp=datetime.fromtimestamp(payload["exp"], tz=timezone.utc),
            iat=datetime.fromtimestamp(payload["iat"], tz=timezone.utc),
            jti=payload.get("jti", ""),
            roles=payload.get("roles", []),
            permissions=payload.get("permissions", [])
        )
        
    except JWTError as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"}
        )


# ===================
# FastAPI Security
# ===================

security_scheme = HTTPBearer(
    scheme_name="JWT",
    description="Enter your JWT access token"
)


async def get_current_user_token(
    credentials: HTTPAuthorizationCredentials = Security(security_scheme)
) -> TokenPayload:
    """
    FastAPI dependency to get and validate current user's token.
    
    Usage:
        @app.get("/protected")
        async def protected_route(
            token: TokenPayload = Depends(get_current_user_token)
        ):
            return {"user_id": token.sub}
    """
    token = credentials.credentials
    payload = decode_token(token)
    
    if payload.type != TokenType.ACCESS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    return payload


# ===================
# Role-Based Access Control
# ===================

class Role(str, Enum):
    """User roles for access control."""
    ADMIN = "admin"
    SOC_ANALYST = "soc_analyst"
    SECURITY_ENGINEER = "security_engineer"
    VIEWER = "viewer"
    API_USER = "api_user"


class Permission(str, Enum):
    """Granular permissions for fine-grained access control."""
    # Threat Intelligence
    READ_THREATS = "read:threats"
    WRITE_THREATS = "write:threats"
    DELETE_THREATS = "delete:threats"
    
    # IOC Management
    READ_IOCS = "read:iocs"
    WRITE_IOCS = "write:iocs"
    DELETE_IOCS = "delete:iocs"
    
    # CVE Analysis
    READ_CVES = "read:cves"
    ANALYZE_CVES = "analyze:cves"
    
    # Reports
    READ_REPORTS = "read:reports"
    GENERATE_REPORTS = "generate:reports"
    DELETE_REPORTS = "delete:reports"
    
    # Incidents
    READ_INCIDENTS = "read:incidents"
    MANAGE_INCIDENTS = "manage:incidents"
    
    # Chat/AI
    USE_AI_CHAT = "use:ai_chat"
    
    # Admin
    MANAGE_USERS = "manage:users"
    VIEW_AUDIT_LOGS = "view:audit_logs"
    MANAGE_SETTINGS = "manage:settings"


# Role to permissions mapping
ROLE_PERMISSIONS: Dict[Role, List[Permission]] = {
    Role.ADMIN: list(Permission),  # All permissions
    Role.SOC_ANALYST: [
        Permission.READ_THREATS,
        Permission.WRITE_THREATS,
        Permission.READ_IOCS,
        Permission.WRITE_IOCS,
        Permission.READ_CVES,
        Permission.ANALYZE_CVES,
        Permission.READ_REPORTS,
        Permission.GENERATE_REPORTS,
        Permission.READ_INCIDENTS,
        Permission.MANAGE_INCIDENTS,
        Permission.USE_AI_CHAT,
    ],
    Role.SECURITY_ENGINEER: [
        Permission.READ_THREATS,
        Permission.READ_IOCS,
        Permission.WRITE_IOCS,
        Permission.READ_CVES,
        Permission.ANALYZE_CVES,
        Permission.READ_REPORTS,
        Permission.GENERATE_REPORTS,
        Permission.READ_INCIDENTS,
        Permission.USE_AI_CHAT,
    ],
    Role.VIEWER: [
        Permission.READ_THREATS,
        Permission.READ_IOCS,
        Permission.READ_CVES,
        Permission.READ_REPORTS,
        Permission.READ_INCIDENTS,
    ],
    Role.API_USER: [
        Permission.READ_THREATS,
        Permission.READ_IOCS,
        Permission.READ_CVES,
        Permission.READ_REPORTS,
    ],
}


def check_permissions(
    required_permissions: List[Permission],
    user_roles: List[str],
    user_permissions: List[str]
) -> bool:
    """
    Check if user has required permissions.
    
    Args:
        required_permissions: Permissions needed for the action
        user_roles: User's assigned roles
        user_permissions: User's direct permissions
        
    Returns:
        True if user has all required permissions
    """
    # Collect all permissions from roles
    all_user_permissions = set(user_permissions)
    
    for role_str in user_roles:
        try:
            role = Role(role_str)
            role_perms = ROLE_PERMISSIONS.get(role, [])
            all_user_permissions.update(p.value for p in role_perms)
        except ValueError:
            continue
    
    # Check if all required permissions are present
    required_set = {p.value for p in required_permissions}
    return required_set.issubset(all_user_permissions)


class PermissionChecker:
    """
    FastAPI dependency for checking permissions.
    
    Usage:
        @app.get("/threats")
        async def get_threats(
            _: None = Depends(PermissionChecker([Permission.READ_THREATS]))
        ):
            return threats
    """
    
    def __init__(self, required_permissions: List[Permission]):
        self.required_permissions = required_permissions
    
    async def __call__(
        self,
        token: TokenPayload = Security(get_current_user_token)
    ) -> TokenPayload:
        if not check_permissions(
            self.required_permissions,
            token.roles,
            token.permissions
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions"
            )
        return token


class RoleChecker:
    """
    FastAPI dependency for checking roles.
    
    Usage:
        @app.get("/admin")
        async def admin_route(
            _: None = Depends(RoleChecker([Role.ADMIN]))
        ):
            return {"admin": True}
    """
    
    def __init__(self, required_roles: List[Role]):
        self.required_roles = required_roles
    
    async def __call__(
        self,
        token: TokenPayload = Security(get_current_user_token)
    ) -> TokenPayload:
        if not any(Role(r) in self.required_roles for r in token.roles if r in [e.value for e in Role]):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role privileges"
            )
        return token


# ===================
# Security Utilities
# ===================

def generate_api_key() -> str:
    """Generate a secure API key."""
    return f"cti_{secrets.token_urlsafe(32)}"


def generate_secure_token(length: int = 32) -> str:
    """Generate a cryptographically secure random token."""
    return secrets.token_urlsafe(length)


# ===================
# Rate Limiting
# ===================

class RateLimitExceeded(HTTPException):
    """Exception raised when rate limit is exceeded."""
    
    def __init__(self, retry_after: int = 60):
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)}
        )


# ===================
# Security Headers Middleware
# ===================

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}


async def add_security_headers(request: Request, call_next):
    """
    Middleware to add security headers to all responses.
    
    Usage:
        app.middleware("http")(add_security_headers)
    """
    response = await call_next(request)
    
    for header, value in SECURITY_HEADERS.items():
        response.headers[header] = value
    
    return response
