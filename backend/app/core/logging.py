"""
Logging Module
==============
Structured logging configuration with JSON output support.

Purpose:
- Centralized logging configuration
- JSON structured logs for log aggregation
- Request/response logging
- Performance tracking

Best Practices:
- Use structured logging for production
- Include correlation IDs
- Never log sensitive data
- Use appropriate log levels
"""

import logging
import sys
import json
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from contextvars import ContextVar
import traceback
import uuid

from app.core.config import get_settings

settings = get_settings()

# Context variable for request correlation
correlation_id: ContextVar[str] = ContextVar('correlation_id', default='')


class JSONFormatter(logging.Formatter):
    """
    Custom JSON formatter for structured logging.
    
    Outputs logs in JSON format for easy parsing by log aggregators
    like ELK stack, Datadog, or Splunk.
    """
    
    def format(self, record: logging.LogRecord) -> str:
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        
        # Add correlation ID if present
        corr_id = correlation_id.get()
        if corr_id:
            log_data["correlation_id"] = corr_id
        
        # Add extra fields
        if hasattr(record, 'extra_data'):
            log_data["data"] = record.extra_data
        
        # Add exception info if present
        if record.exc_info:
            log_data["exception"] = {
                "type": record.exc_info[0].__name__ if record.exc_info[0] else None,
                "message": str(record.exc_info[1]) if record.exc_info[1] else None,
                "traceback": traceback.format_exception(*record.exc_info)
            }
        
        return json.dumps(log_data, default=str)


class ColoredFormatter(logging.Formatter):
    """
    Colored formatter for development/console output.
    """
    
    COLORS = {
        'DEBUG': '\033[36m',    # Cyan
        'INFO': '\033[32m',     # Green
        'WARNING': '\033[33m',  # Yellow
        'ERROR': '\033[31m',    # Red
        'CRITICAL': '\033[35m', # Magenta
    }
    RESET = '\033[0m'
    
    def format(self, record: logging.LogRecord) -> str:
        color = self.COLORS.get(record.levelname, self.RESET)
        
        # Format timestamp
        timestamp = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]
        
        # Get correlation ID
        corr_id = correlation_id.get()
        corr_str = f"[{corr_id[:8]}] " if corr_id else ""
        
        # Format message
        formatted = (
            f"{color}{timestamp} | {record.levelname:8} | "
            f"{corr_str}{record.name}:{record.funcName}:{record.lineno} | "
            f"{record.getMessage()}{self.RESET}"
        )
        
        if record.exc_info:
            formatted += f"\n{self.formatException(record.exc_info)}"
        
        return formatted


def setup_logging() -> None:
    """
    Configure application logging based on settings.
    
    Call this once at application startup.
    """
    # Determine log level
    log_level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)
    
    # Create root logger
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level)
    
    # Remove existing handlers
    root_logger.handlers.clear()
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(log_level)
    
    # Choose formatter based on environment
    if settings.LOG_FORMAT == "json":
        formatter = JSONFormatter()
    else:
        formatter = ColoredFormatter()
    
    console_handler.setFormatter(formatter)
    root_logger.addHandler(console_handler)
    
    # File handler (JSON format for aggregation)
    if settings.LOG_FILE_PATH:
        try:
            from pathlib import Path
            Path(settings.LOG_FILE_PATH).parent.mkdir(parents=True, exist_ok=True)
            
            file_handler = logging.FileHandler(settings.LOG_FILE_PATH)
            file_handler.setLevel(log_level)
            file_handler.setFormatter(JSONFormatter())
            root_logger.addHandler(file_handler)
        except Exception as e:
            root_logger.warning(f"Could not set up file logging: {e}")
    
    # Suppress noisy loggers
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """
    Get a logger instance with the given name.
    
    Args:
        name: Logger name (usually __name__)
        
    Returns:
        Configured logger instance
    """
    return logging.getLogger(name)


class LoggerAdapter(logging.LoggerAdapter):
    """
    Logger adapter that includes extra context in all log messages.
    
    Usage:
        logger = LoggerAdapter(get_logger(__name__), {"service": "threats"})
        logger.info("Processing threat", extra_data={"threat_id": 123})
    """
    
    def process(self, msg: str, kwargs: Dict[str, Any]) -> tuple:
        # Merge extra data
        extra = kwargs.get('extra', {})
        extra.update(self.extra)
        
        # Handle extra_data parameter
        if 'extra_data' in kwargs:
            extra['extra_data'] = kwargs.pop('extra_data')
        
        kwargs['extra'] = extra
        return msg, kwargs


def generate_correlation_id() -> str:
    """Generate a new correlation ID for request tracking."""
    return str(uuid.uuid4())


def set_correlation_id(corr_id: Optional[str] = None) -> str:
    """
    Set the correlation ID for the current context.
    
    Args:
        corr_id: Correlation ID to set, generates new if None
        
    Returns:
        The set correlation ID
    """
    if corr_id is None:
        corr_id = generate_correlation_id()
    correlation_id.set(corr_id)
    return corr_id


def get_correlation_id() -> str:
    """Get the current correlation ID."""
    return correlation_id.get()


# ===================
# Audit Logging
# ===================

class AuditLogger:
    """
    Specialized logger for security audit events.
    
    Records security-relevant events in a structured format
    for compliance and forensic analysis.
    """
    
    def __init__(self):
        self.logger = get_logger("audit")
    
    def log_event(
        self,
        event_type: str,
        user_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        action: str = "unknown",
        outcome: str = "success",
        details: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None
    ) -> None:
        """
        Log an audit event.
        
        Args:
            event_type: Type of event (auth, access, modification, etc.)
            user_id: ID of user performing action
            resource_type: Type of resource being accessed
            resource_id: ID of specific resource
            action: Action being performed
            outcome: Result of action (success, failure, denied)
            details: Additional event details
            ip_address: Client IP address
        """
        audit_data = {
            "event_type": event_type,
            "user_id": user_id,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "action": action,
            "outcome": outcome,
            "ip_address": ip_address,
            "correlation_id": get_correlation_id(),
            "details": details or {}
        }
        
        # Use INFO for success, WARNING for failures
        level = logging.INFO if outcome == "success" else logging.WARNING
        self.logger.log(level, f"Audit: {event_type}.{action}", extra={"extra_data": audit_data})
    
    def log_authentication(
        self,
        user_id: str,
        action: str,
        outcome: str,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """Log authentication-related events."""
        self.log_event(
            event_type="authentication",
            user_id=user_id,
            action=action,
            outcome=outcome,
            ip_address=ip_address,
            details=details
        )
    
    def log_access(
        self,
        user_id: str,
        resource_type: str,
        resource_id: str,
        action: str,
        outcome: str,
        details: Optional[Dict[str, Any]] = None
    ) -> None:
        """Log resource access events."""
        self.log_event(
            event_type="access",
            user_id=user_id,
            resource_type=resource_type,
            resource_id=resource_id,
            action=action,
            outcome=outcome,
            details=details
        )


# Global audit logger instance
audit_logger = AuditLogger()


# ===================
# Performance Logging
# ===================

class PerformanceLogger:
    """
    Logger for tracking performance metrics.
    """
    
    def __init__(self):
        self.logger = get_logger("performance")
    
    def log_request(
        self,
        method: str,
        path: str,
        status_code: int,
        duration_ms: float,
        user_id: Optional[str] = None
    ) -> None:
        """Log HTTP request performance."""
        perf_data = {
            "type": "http_request",
            "method": method,
            "path": path,
            "status_code": status_code,
            "duration_ms": round(duration_ms, 2),
            "user_id": user_id,
            "correlation_id": get_correlation_id()
        }
        self.logger.info(
            f"{method} {path} {status_code} {duration_ms:.2f}ms",
            extra={"extra_data": perf_data}
        )
    
    def log_llm_call(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        duration_ms: float,
        success: bool = True
    ) -> None:
        """Log LLM API call performance."""
        perf_data = {
            "type": "llm_call",
            "model": model,
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "duration_ms": round(duration_ms, 2),
            "success": success,
            "correlation_id": get_correlation_id()
        }
        self.logger.info(
            f"LLM {model}: {prompt_tokens}+{completion_tokens} tokens, {duration_ms:.2f}ms",
            extra={"extra_data": perf_data}
        )
    
    def log_db_query(
        self,
        query_type: str,
        table: str,
        duration_ms: float,
        row_count: Optional[int] = None
    ) -> None:
        """Log database query performance."""
        perf_data = {
            "type": "db_query",
            "query_type": query_type,
            "table": table,
            "duration_ms": round(duration_ms, 2),
            "row_count": row_count,
            "correlation_id": get_correlation_id()
        }
        self.logger.info(
            f"DB {query_type} {table}: {duration_ms:.2f}ms",
            extra={"extra_data": perf_data}
        )


# Global performance logger instance
perf_logger = PerformanceLogger()
