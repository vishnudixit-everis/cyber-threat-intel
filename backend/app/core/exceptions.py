"""
Custom Exceptions Module
========================
Centralized exception handling for the application.

Purpose:
- Consistent error responses
- Proper HTTP status codes
- Detailed error information for debugging
- Safe error messages for production

Security Considerations:
- Never expose internal details in production
- Log detailed errors server-side
- Use generic messages for clients
"""

from typing import Any, Dict, Optional, List
from fastapi import HTTPException, status


class CyberThreatIntelException(Exception):
    """
    Base exception for all application-specific errors.
    
    Attributes:
        message: Human-readable error message
        error_code: Machine-readable error code
        details: Additional error details
    """
    
    def __init__(
        self,
        message: str,
        error_code: str = "INTERNAL_ERROR",
        details: Optional[Dict[str, Any]] = None
    ):
        self.message = message
        self.error_code = error_code
        self.details = details or {}
        super().__init__(self.message)


# ===================
# Authentication Exceptions
# ===================

class AuthenticationError(HTTPException):
    """Raised when authentication fails."""
    
    def __init__(
        self,
        detail: str = "Authentication failed",
        headers: Optional[Dict[str, str]] = None
    ):
        super().__init__(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=detail,
            headers=headers or {"WWW-Authenticate": "Bearer"}
        )


class InvalidCredentialsError(AuthenticationError):
    """Raised when credentials are invalid."""
    
    def __init__(self):
        super().__init__(detail="Invalid email or password")


class TokenExpiredError(AuthenticationError):
    """Raised when a token has expired."""
    
    def __init__(self):
        super().__init__(detail="Token has expired")


class InvalidTokenError(AuthenticationError):
    """Raised when a token is invalid."""
    
    def __init__(self, reason: str = "Invalid token"):
        super().__init__(detail=reason)


# ===================
# Authorization Exceptions
# ===================

class AuthorizationError(HTTPException):
    """Raised when user lacks required permissions."""
    
    def __init__(
        self,
        detail: str = "Insufficient permissions",
        required_permissions: Optional[List[str]] = None
    ):
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail
        )
        self.required_permissions = required_permissions


class ResourceForbiddenError(AuthorizationError):
    """Raised when access to a specific resource is denied."""
    
    def __init__(self, resource_type: str, resource_id: str):
        super().__init__(
            detail=f"Access denied to {resource_type} with ID {resource_id}"
        )


# ===================
# Resource Exceptions
# ===================

class ResourceNotFoundError(HTTPException):
    """Raised when a requested resource doesn't exist."""
    
    def __init__(
        self,
        resource_type: str,
        resource_id: Optional[str] = None,
        detail: Optional[str] = None
    ):
        message = detail or f"{resource_type} not found"
        if resource_id:
            message = f"{resource_type} with ID '{resource_id}' not found"
        
        super().__init__(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=message
        )


class ResourceAlreadyExistsError(HTTPException):
    """Raised when trying to create a duplicate resource."""
    
    def __init__(
        self,
        resource_type: str,
        identifier: str,
        field: str = "id"
    ):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"{resource_type} with {field} '{identifier}' already exists"
        )


class ResourceConflictError(HTTPException):
    """Raised when there's a conflict with the current resource state."""
    
    def __init__(self, detail: str):
        super().__init__(
            status_code=status.HTTP_409_CONFLICT,
            detail=detail
        )


# ===================
# Validation Exceptions
# ===================

class ValidationError(HTTPException):
    """Raised when request validation fails."""
    
    def __init__(
        self,
        detail: str,
        field: Optional[str] = None,
        errors: Optional[List[Dict[str, Any]]] = None
    ):
        error_detail = {"message": detail}
        if field:
            error_detail["field"] = field
        if errors:
            error_detail["errors"] = errors
        
        super().__init__(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=error_detail
        )


class InvalidInputError(ValidationError):
    """Raised when input data is invalid."""
    
    def __init__(self, field: str, reason: str):
        super().__init__(
            detail=f"Invalid value for '{field}': {reason}",
            field=field
        )


# ===================
# External Service Exceptions
# ===================

class ExternalServiceError(HTTPException):
    """Raised when an external service call fails."""
    
    def __init__(
        self,
        service_name: str,
        detail: Optional[str] = None,
        status_code: int = status.HTTP_502_BAD_GATEWAY
    ):
        message = f"External service error: {service_name}"
        if detail:
            message = f"{message} - {detail}"
        
        super().__init__(
            status_code=status_code,
            detail=message
        )


class LLMServiceError(ExternalServiceError):
    """Raised when LLM API call fails."""
    
    def __init__(self, detail: str = "LLM service unavailable"):
        super().__init__(
            service_name="LLM",
            detail=detail,
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE
        )


class VectorDBError(ExternalServiceError):
    """Raised when Vector DB operation fails."""
    
    def __init__(self, detail: str = "Vector database error"):
        super().__init__(
            service_name="VectorDB",
            detail=detail
        )


class ThreatFeedError(ExternalServiceError):
    """Raised when threat feed API fails."""
    
    def __init__(self, feed_name: str, detail: Optional[str] = None):
        super().__init__(
            service_name=f"ThreatFeed:{feed_name}",
            detail=detail
        )


# ===================
# Rate Limiting Exceptions
# ===================

class RateLimitExceededError(HTTPException):
    """Raised when rate limit is exceeded."""
    
    def __init__(
        self,
        retry_after: int = 60,
        limit_type: str = "requests"
    ):
        super().__init__(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for {limit_type}. Retry after {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)}
        )


# ===================
# Agent Exceptions
# ===================

class AgentError(CyberThreatIntelException):
    """Base exception for AI agent errors."""
    
    def __init__(
        self,
        agent_name: str,
        message: str,
        details: Optional[Dict[str, Any]] = None
    ):
        super().__init__(
            message=f"Agent '{agent_name}' error: {message}",
            error_code="AGENT_ERROR",
            details={"agent": agent_name, **(details or {})}
        )


class AgentTimeoutError(AgentError):
    """Raised when an agent task times out."""
    
    def __init__(self, agent_name: str, timeout_seconds: int):
        super().__init__(
            agent_name=agent_name,
            message=f"Task timed out after {timeout_seconds} seconds",
            details={"timeout_seconds": timeout_seconds}
        )


class AgentExecutionError(AgentError):
    """Raised when an agent fails to execute a task."""
    
    def __init__(self, agent_name: str, task: str, reason: str):
        super().__init__(
            agent_name=agent_name,
            message=f"Failed to execute task '{task}': {reason}",
            details={"task": task, "reason": reason}
        )


# ===================
# RAG Pipeline Exceptions
# ===================

class RAGError(CyberThreatIntelException):
    """Base exception for RAG pipeline errors."""
    
    def __init__(
        self,
        message: str,
        stage: str = "unknown",
        details: Optional[Dict[str, Any]] = None
    ):
        super().__init__(
            message=f"RAG error in {stage}: {message}",
            error_code="RAG_ERROR",
            details={"stage": stage, **(details or {})}
        )


class EmbeddingError(RAGError):
    """Raised when embedding generation fails."""
    
    def __init__(self, message: str):
        super().__init__(
            message=message,
            stage="embedding"
        )


class RetrievalError(RAGError):
    """Raised when document retrieval fails."""
    
    def __init__(self, message: str, query: Optional[str] = None):
        super().__init__(
            message=message,
            stage="retrieval",
            details={"query": query} if query else None
        )


class IngestionError(RAGError):
    """Raised when document ingestion fails."""
    
    def __init__(self, message: str, source: Optional[str] = None):
        super().__init__(
            message=message,
            stage="ingestion",
            details={"source": source} if source else None
        )


# ===================
# Database Exceptions
# ===================

class DatabaseError(HTTPException):
    """Raised when a database operation fails."""
    
    def __init__(self, detail: str = "Database operation failed"):
        super().__init__(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=detail
        )


class DatabaseConnectionError(DatabaseError):
    """Raised when database connection fails."""
    
    def __init__(self):
        super().__init__(detail="Unable to connect to database")


class DatabaseTransactionError(DatabaseError):
    """Raised when a database transaction fails."""
    
    def __init__(self, operation: str):
        super().__init__(detail=f"Transaction failed during {operation}")


# ===================
# Exception Handlers
# ===================

def create_error_response(
    status_code: int,
    message: str,
    error_code: str,
    details: Optional[Dict[str, Any]] = None,
    correlation_id: Optional[str] = None
) -> Dict[str, Any]:
    """
    Create a standardized error response.
    
    Returns:
        Structured error response dictionary
    """
    response = {
        "success": False,
        "error": {
            "code": error_code,
            "message": message,
            "status_code": status_code
        }
    }
    
    if details:
        response["error"]["details"] = details
    
    if correlation_id:
        response["error"]["correlation_id"] = correlation_id
    
    return response
