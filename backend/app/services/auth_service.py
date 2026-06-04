"""
Authentication Service
======================
Business logic for user authentication and session management.
"""

from typing import Optional, Tuple, Dict, Any
from datetime import datetime, timezone, timedelta
import secrets

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_, delete

from app.core.config import settings
from app.core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
)
from app.core.logging import get_logger
from app.models.user import User, UserSession, APIKey

logger = get_logger(__name__)


class AuthService:
    """
    Service for authentication operations.
    
    Handles:
    - User registration
    - Login/logout
    - Token management
    - Session management
    - API key management
    """
    
    def __init__(self, db: AsyncSession):
        self.db = db
    
    async def register_user(
        self,
        email: str,
        password: str,
        full_name: str,
        role: str = "viewer"
    ) -> User:
        """Register a new user."""
        # Check if user exists
        existing = await self.db.execute(
            select(User).where(User.email == email)
        )
        if existing.scalar_one_or_none():
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("User with this email already exists")
        
        # Create user
        user = User(
            email=email,
            hashed_password=get_password_hash(password),
            full_name=full_name,
            role=role,
            is_active=True
        )
        
        self.db.add(user)
        await self.db.commit()
        await self.db.refresh(user)
        
        logger.info(f"Registered new user: {email}")
        
        return user
    
    async def authenticate_user(
        self,
        email: str,
        password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None
    ) -> Tuple[User, str, str]:
        """
        Authenticate user and create tokens.
        
        Returns (user, access_token, refresh_token)
        """
        # Find user
        result = await self.db.execute(
            select(User).where(User.email == email)
        )
        user = result.scalar_one_or_none()
        
        if not user:
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("Invalid credentials")
        
        # Check password
        if not verify_password(password, user.hashed_password):
            # Increment failed attempts
            user.failed_login_attempts += 1
            
            # Lock account after too many failures
            if user.failed_login_attempts >= 5:
                user.is_locked = True
                user.locked_at = datetime.now(timezone.utc)
            
            await self.db.commit()
            
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("Invalid credentials")
        
        # Check if account is locked
        if user.is_locked:
            # Check if lock has expired (1 hour)
            if user.locked_at:
                lock_expiry = user.locked_at + timedelta(hours=1)
                if datetime.now(timezone.utc) > lock_expiry:
                    user.is_locked = False
                    user.failed_login_attempts = 0
                else:
                    from app.core.exceptions import AuthenticationError
                    raise AuthenticationError("Account is temporarily locked")
        
        # Check if user is active
        if not user.is_active:
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("Account is disabled")
        
        # Reset failed attempts on successful login
        user.failed_login_attempts = 0
        user.last_login = datetime.now(timezone.utc)
        
        # Create tokens
        access_token = create_access_token(
            data={"sub": str(user.id), "role": user.role}
        )
        refresh_token = create_refresh_token(
            data={"sub": str(user.id)}
        )
        
        # Create session
        session = UserSession(
            user_id=user.id,
            refresh_token=refresh_token,
            ip_address=ip_address,
            user_agent=user_agent,
            expires_at=datetime.now(timezone.utc) + timedelta(days=7)
        )
        
        self.db.add(session)
        await self.db.commit()
        
        logger.info(f"User logged in: {email}")
        
        return user, access_token, refresh_token
    
    async def refresh_tokens(
        self,
        refresh_token: str
    ) -> Tuple[str, str]:
        """
        Refresh access and refresh tokens.
        
        Returns (new_access_token, new_refresh_token)
        """
        from app.core.security import decode_token
        
        try:
            payload = decode_token(refresh_token)
        except Exception:
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("Invalid refresh token")
        
        # Find session
        result = await self.db.execute(
            select(UserSession).where(
                and_(
                    UserSession.refresh_token == refresh_token,
                    UserSession.is_revoked == False,
                    UserSession.expires_at > datetime.now(timezone.utc)
                )
            )
        )
        session = result.scalar_one_or_none()
        
        if not session:
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("Session not found or expired")
        
        # Get user
        user_result = await self.db.execute(
            select(User).where(User.id == session.user_id)
        )
        user = user_result.scalar_one_or_none()
        
        if not user or not user.is_active:
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("User not found or inactive")
        
        # Create new tokens
        new_access_token = create_access_token(
            data={"sub": str(user.id), "role": user.role}
        )
        new_refresh_token = create_refresh_token(
            data={"sub": str(user.id)}
        )
        
        # Update session
        session.refresh_token = new_refresh_token
        session.expires_at = datetime.now(timezone.utc) + timedelta(days=7)
        
        await self.db.commit()
        
        return new_access_token, new_refresh_token
    
    async def logout(
        self,
        user_id: str,
        refresh_token: Optional[str] = None,
        all_sessions: bool = False
    ) -> None:
        """
        Logout user by revoking sessions.
        
        Args:
            refresh_token: Revoke specific session
            all_sessions: Revoke all user sessions
        """
        if all_sessions:
            # Revoke all sessions
            result = await self.db.execute(
                select(UserSession).where(UserSession.user_id == user_id)
            )
            sessions = result.scalars().all()
            
            for session in sessions:
                session.is_revoked = True
        
        elif refresh_token:
            # Revoke specific session
            result = await self.db.execute(
                select(UserSession).where(
                    UserSession.refresh_token == refresh_token
                )
            )
            session = result.scalar_one_or_none()
            
            if session:
                session.is_revoked = True
        
        await self.db.commit()
        
        logger.info(f"User logged out: {user_id}")
    
    async def change_password(
        self,
        user_id: str,
        current_password: str,
        new_password: str
    ) -> bool:
        """Change user password."""
        result = await self.db.execute(
            select(User).where(User.id == user_id)
        )
        user = result.scalar_one_or_none()
        
        if not user:
            from app.core.exceptions import ResourceNotFoundError
            raise ResourceNotFoundError("User not found")
        
        # Verify current password
        if not verify_password(current_password, user.hashed_password):
            from app.core.exceptions import AuthenticationError
            raise AuthenticationError("Current password is incorrect")
        
        # Update password
        user.hashed_password = get_password_hash(new_password)
        user.password_changed_at = datetime.now(timezone.utc)
        
        # Revoke all sessions
        await self.logout(user_id, all_sessions=True)
        
        await self.db.commit()
        
        logger.info(f"Password changed for user: {user_id}")
        
        return True
    
    async def create_api_key(
        self,
        user_id: str,
        name: str,
        permissions: list = None
    ) -> Tuple[str, APIKey]:
        """
        Create a new API key for a user.
        
        Returns (raw_key, api_key_record)
        The raw key is only shown once.
        """
        # Generate random API key
        raw_key = f"cti_{secrets.token_urlsafe(32)}"
        key_hash = get_password_hash(raw_key)
        
        api_key = APIKey(
            user_id=user_id,
            name=name,
            key_hash=key_hash,
            key_prefix=raw_key[:12],
            permissions=permissions or ["read"]
        )
        
        self.db.add(api_key)
        await self.db.commit()
        await self.db.refresh(api_key)
        
        logger.info(f"API key created: {name} for user {user_id}")
        
        return raw_key, api_key
    
    async def validate_api_key(
        self,
        raw_key: str
    ) -> Optional[User]:
        """
        Validate an API key and return the associated user.
        """
        # Extract prefix for lookup
        key_prefix = raw_key[:12]
        
        result = await self.db.execute(
            select(APIKey).where(
                and_(
                    APIKey.key_prefix == key_prefix,
                    APIKey.is_active == True
                )
            )
        )
        api_key = result.scalar_one_or_none()
        
        if not api_key:
            return None
        
        # Verify full key
        if not verify_password(raw_key, api_key.key_hash):
            return None
        
        # Check expiry
        if api_key.expires_at and api_key.expires_at < datetime.now(timezone.utc):
            return None
        
        # Update last used
        api_key.last_used_at = datetime.now(timezone.utc)
        await self.db.commit()
        
        # Get user
        user_result = await self.db.execute(
            select(User).where(User.id == api_key.user_id)
        )
        return user_result.scalar_one_or_none()
    
    async def revoke_api_key(
        self,
        user_id: str,
        api_key_id: str
    ) -> bool:
        """Revoke an API key."""
        result = await self.db.execute(
            select(APIKey).where(
                and_(
                    APIKey.id == api_key_id,
                    APIKey.user_id == user_id
                )
            )
        )
        api_key = result.scalar_one_or_none()
        
        if not api_key:
            return False
        
        api_key.is_active = False
        await self.db.commit()
        
        logger.info(f"API key revoked: {api_key_id}")
        
        return True
