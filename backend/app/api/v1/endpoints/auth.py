"""
Authentication API Endpoints
============================
Handles user authentication and authorization.

Endpoints:
- POST /auth/register - Register new user
- POST /auth/login - User login
- POST /auth/refresh - Refresh access token
- POST /auth/logout - User logout
- GET /auth/me - Get current user profile
- PUT /auth/me - Update current user profile
- POST /auth/password/change - Change password
"""

from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.logging import get_logger, audit_logger
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
    get_current_user_token,
    TokenPayload,
)
from app.db.session import get_db
from app.schemas.user import (
    UserCreate,
    UserResponse,
    LoginRequest,
    LoginResponse,
    RefreshTokenRequest,
    TokenResponse,
    PasswordChange,
)

settings = get_settings()
logger = get_logger(__name__)
router = APIRouter()


# ===================
# Registration
# ===================

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user"
)
async def register(
    user_data: UserCreate,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Register a new user account.
    
    - **email**: Valid email address (must be unique)
    - **password**: Strong password (8+ chars, mixed case, numbers, symbols)
    - **full_name**: User's full name
    - **role**: Initial role (default: viewer)
    """
    from sqlalchemy import select
    from app.models.user import User
    
    # Check if email exists
    result = await db.execute(
        select(User).where(User.email == user_data.email)
    )
    existing_user = result.scalar_one_or_none()
    
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email already registered"
        )
    
    # Create user
    new_user = User(
        email=user_data.email,
        hashed_password=hash_password(user_data.password),
        full_name=user_data.full_name,
        role=user_data.role.value,
        department=user_data.department,
        title=user_data.title,
    )
    
    db.add(new_user)
    await db.commit()
    await db.refresh(new_user)
    
    # Audit log
    audit_logger.log_authentication(
        user_id=new_user.id,
        action="register",
        outcome="success",
        ip_address=request.client.host if request.client else None
    )
    
    logger.info(f"New user registered: {new_user.email}")
    
    return new_user


# ===================
# Login
# ===================

@router.post(
    "/login",
    response_model=LoginResponse,
    summary="User login"
)
async def login(
    login_data: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db)
):
    """
    Authenticate user and return access tokens.
    
    - **email**: User email
    - **password**: User password
    - **remember_me**: Extend token validity
    
    Returns access token and refresh token.
    """
    from sqlalchemy import select
    from app.models.user import User, UserStatus
    
    # Find user
    result = await db.execute(
        select(User).where(User.email == login_data.email)
    )
    user = result.scalar_one_or_none()
    
    if not user:
        audit_logger.log_authentication(
            user_id=login_data.email,
            action="login",
            outcome="failure",
            ip_address=request.client.host if request.client else None,
            details={"reason": "user_not_found"}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Check if account is locked
    if user.is_locked():
        audit_logger.log_authentication(
            user_id=user.id,
            action="login",
            outcome="denied",
            ip_address=request.client.host if request.client else None,
            details={"reason": "account_locked"}
        )
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked. Try again later."
        )
    
    # Verify password
    if not verify_password(login_data.password, user.hashed_password):
        user.record_failed_login()
        await db.commit()
        
        audit_logger.log_authentication(
            user_id=user.id,
            action="login",
            outcome="failure",
            ip_address=request.client.host if request.client else None,
            details={"reason": "invalid_password"}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password"
        )
    
    # Check account status
    if user.status != UserStatus.ACTIVE.value:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Account is {user.status}"
        )
    
    # Generate tokens
    access_token = create_access_token(
        subject=user.id,
        roles=[user.role],
        permissions=user.permissions or []
    )
    refresh_token = create_refresh_token(subject=user.id)
    
    # Record successful login
    user.record_successful_login(
        ip_address=request.client.host if request.client else "unknown"
    )
    await db.commit()
    
    audit_logger.log_authentication(
        user_id=user.id,
        action="login",
        outcome="success",
        ip_address=request.client.host if request.client else None
    )
    
    return LoginResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user)
    )


# ===================
# Token Refresh
# ===================

@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Refresh access token"
)
async def refresh_token(
    token_data: RefreshTokenRequest,
    db: AsyncSession = Depends(get_db)
):
    """
    Refresh access token using refresh token.
    
    - **refresh_token**: Valid refresh token from login
    
    Returns new access token.
    """
    from sqlalchemy import select
    from app.models.user import User
    from app.core.security import TokenType
    
    try:
        payload = decode_token(token_data.refresh_token)
        
        if payload.type != TokenType.REFRESH:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token type"
            )
        
        # Get user
        result = await db.execute(
            select(User).where(User.id == payload.sub)
        )
        user = result.scalar_one_or_none()
        
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="User not found"
            )
        
        # Generate new access token
        access_token = create_access_token(
            subject=user.id,
            roles=[user.role],
            permissions=user.permissions or []
        )
        
        return TokenResponse(
            access_token=access_token,
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Token refresh error: {e}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )


# ===================
# Logout
# ===================

@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="User logout"
)
async def logout(
    request: Request,
    token: TokenPayload = Depends(get_current_user_token)
):
    """
    Logout current user session.
    
    In a production system, this would:
    - Invalidate the current access token
    - Invalidate the associated refresh token
    - Clear any server-side session data
    """
    # In production: add token JTI to blacklist in Redis
    # await redis.set(f"blacklist:{token.jti}", "1", ex=token.exp - datetime.now())
    
    audit_logger.log_authentication(
        user_id=token.sub,
        action="logout",
        outcome="success",
        ip_address=request.client.host if request.client else None
    )
    
    return None


# ===================
# Get Current User
# ===================

@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current user profile"
)
async def get_current_user(
    token: TokenPayload = Depends(get_current_user_token),
    db: AsyncSession = Depends(get_db)
):
    """
    Get profile information for the currently authenticated user.
    """
    from sqlalchemy import select
    from app.models.user import User
    
    result = await db.execute(
        select(User).where(User.id == token.sub)
    )
    user = result.scalar_one_or_none()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    return user


# ===================
# Change Password
# ===================

@router.post(
    "/password/change",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Change password"
)
async def change_password(
    password_data: PasswordChange,
    request: Request,
    token: TokenPayload = Depends(get_current_user_token),
    db: AsyncSession = Depends(get_db)
):
    """
    Change password for the current user.
    
    - **current_password**: Current password for verification
    - **new_password**: New strong password
    """
    from sqlalchemy import select
    from app.models.user import User
    
    result = await db.execute(
        select(User).where(User.id == token.sub)
    )
    user = result.scalar_one_or_none()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Verify current password
    if not verify_password(password_data.current_password, user.hashed_password):
        audit_logger.log_authentication(
            user_id=user.id,
            action="password_change",
            outcome="failure",
            ip_address=request.client.host if request.client else None,
            details={"reason": "invalid_current_password"}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect"
        )
    
    # Update password
    user.hashed_password = hash_password(password_data.new_password)
    user.password_changed_at = datetime.now(timezone.utc)
    
    await db.commit()
    
    audit_logger.log_authentication(
        user_id=user.id,
        action="password_change",
        outcome="success",
        ip_address=request.client.host if request.client else None
    )
    
    return None
