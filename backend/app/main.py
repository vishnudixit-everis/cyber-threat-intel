"""
FastAPI Main Application
========================
Entry point for the Cyber Threat Intelligence API.

Purpose:
- Initialize FastAPI application
- Configure middleware
- Register routers
- Setup lifespan events

Production Features:
- CORS configuration
- Rate limiting
- Security headers
- Request logging
- Health checks
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
import time

from app.core.config import get_settings
from app.core.logging import (
    setup_logging,
    get_logger,
    set_correlation_id,
    get_correlation_id,
    perf_logger,
)
from app.core.security import add_security_headers
from app.core.exceptions import (
    CyberThreatIntelException,
    create_error_response,
)
from app.db.session import init_db, close_db, check_db_health
from app.api.v1.router import api_router

settings = get_settings()
logger = get_logger(__name__)


# ===================
# Lifespan Management
# ===================

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    """
    Application lifespan manager.
    
    Handles startup and shutdown events.
    """
    # Startup
    logger.info("Starting Cyber Threat Intelligence Platform...")
    setup_logging()
    
    # Initialize database
    try:
        await init_db()
        logger.info("Database connection established")
    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
    
    # Initialize Redis (optional)
    # await init_redis()
    
    # Initialize vector store
    # await init_vector_store()
    
    logger.info(f"Application started: {settings.APP_NAME} v{settings.APP_VERSION}")
    
    yield  # Application runs
    
    # Shutdown
    logger.info("Shutting down application...")
    
    # Close database connections
    await close_db()
    
    # Close Redis connections
    # await close_redis()
    
    logger.info("Application shutdown complete")


# ===================
# Application Factory
# ===================

def create_application() -> FastAPI:
    """
    Create and configure FastAPI application.
    
    Returns:
        Configured FastAPI application instance
    """
    
    app = FastAPI(
        title=settings.APP_NAME,
        description="""
        ## AI-Powered Cybersecurity Threat Intelligence Platform
        
        A comprehensive platform for threat intelligence, vulnerability management,
        and incident response powered by Multi-Agent AI and RAG.
        
        ### Features
        - **Threat Intelligence**: Real-time threat collection and analysis
        - **Vulnerability Management**: CVE analysis with EPSS and KEV integration
        - **IOC Analysis**: Indicator correlation and enrichment
        - **Incident Response**: AI-generated response recommendations
        - **RAG Knowledge Base**: Contextual cybersecurity knowledge retrieval
        - **Report Generation**: Automated threat intelligence reports
        
        ### Authentication
        All endpoints require JWT authentication. Use the `/auth/login` endpoint
        to obtain access tokens.
        """,
        version=settings.APP_VERSION,
        docs_url="/docs" if settings.DEBUG else None,
        redoc_url="/redoc" if settings.DEBUG else None,
        openapi_url="/openapi.json" if settings.DEBUG else None,
        lifespan=lifespan,
    )
    
    # Configure CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Correlation-ID", "X-Request-ID"],
    )
    
    # Add GZip compression
    app.add_middleware(GZipMiddleware, minimum_size=1000)
    
    # Add security headers middleware
    if settings.ENABLE_SECURITY_HEADERS:
        app.middleware("http")(add_security_headers)
    
    # Register exception handlers
    register_exception_handlers(app)
    
    # Register middleware
    register_middleware(app)
    
    # Register routers
    app.include_router(api_router, prefix=settings.API_V1_PREFIX)
    
    # Health check endpoints
    register_health_endpoints(app)
    
    return app


# ===================
# Exception Handlers
# ===================

def register_exception_handlers(app: FastAPI) -> None:
    """Register custom exception handlers."""
    
    @app.exception_handler(CyberThreatIntelException)
    async def custom_exception_handler(
        request: Request,
        exc: CyberThreatIntelException
    ) -> JSONResponse:
        """Handle custom application exceptions."""
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=create_error_response(
                status_code=500,
                message=exc.message,
                error_code=exc.error_code,
                details=exc.details,
                correlation_id=get_correlation_id()
            ),
        )
    
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request,
        exc: RequestValidationError
    ) -> JSONResponse:
        """Handle request validation errors."""
        errors = []
        for error in exc.errors():
            errors.append({
                "field": ".".join(str(loc) for loc in error["loc"]),
                "message": error["msg"],
                "type": error["type"]
            })
        
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=create_error_response(
                status_code=422,
                message="Validation error",
                error_code="VALIDATION_ERROR",
                details={"errors": errors},
                correlation_id=get_correlation_id()
            ),
        )
    
    @app.exception_handler(Exception)
    async def general_exception_handler(
        request: Request,
        exc: Exception
    ) -> JSONResponse:
        """Handle unhandled exceptions."""
        logger.error(f"Unhandled exception: {exc}", exc_info=True)
        
        # Don't expose internal errors in production
        message = str(exc) if settings.DEBUG else "Internal server error"
        
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=create_error_response(
                status_code=500,
                message=message,
                error_code="INTERNAL_ERROR",
                correlation_id=get_correlation_id()
            ),
        )


# ===================
# Middleware
# ===================

def register_middleware(app: FastAPI) -> None:
    """Register custom middleware."""
    
    @app.middleware("http")
    async def correlation_id_middleware(request: Request, call_next):
        """Add correlation ID to all requests."""
        # Get or generate correlation ID
        correlation_id = request.headers.get("X-Correlation-ID")
        correlation_id = set_correlation_id(correlation_id)
        
        response = await call_next(request)
        
        # Add correlation ID to response
        response.headers["X-Correlation-ID"] = correlation_id
        
        return response
    
    @app.middleware("http")
    async def request_logging_middleware(request: Request, call_next):
        """Log request/response details."""
        start_time = time.perf_counter()
        
        # Process request
        response = await call_next(request)
        
        # Calculate duration
        duration_ms = (time.perf_counter() - start_time) * 1000
        
        # Log request
        if settings.ENABLE_ACCESS_LOG:
            perf_logger.log_request(
                method=request.method,
                path=request.url.path,
                status_code=response.status_code,
                duration_ms=duration_ms
            )
        
        # Add timing header
        response.headers["X-Response-Time"] = f"{duration_ms:.2f}ms"
        
        return response


# ===================
# Health Endpoints
# ===================

def register_health_endpoints(app: FastAPI) -> None:
    """Register health check endpoints."""
    
    @app.get("/health", tags=["Health"])
    async def health_check():
        """
        Basic health check endpoint.
        
        Returns 200 if the application is running.
        """
        return {
            "status": "healthy",
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT
        }
    
    @app.get("/health/ready", tags=["Health"])
    async def readiness_check():
        """
        Readiness check endpoint.
        
        Checks if all dependencies are available.
        """
        checks = {}
        overall_healthy = True
        
        # Check database
        db_health = await check_db_health()
        checks["database"] = db_health
        if db_health.get("status") != "healthy":
            overall_healthy = False
        
        # Check Redis (if configured)
        # redis_health = await check_redis_health()
        # checks["redis"] = redis_health
        
        # Check Vector Store
        # vector_health = await check_vector_health()
        # checks["vector_store"] = vector_health
        
        return {
            "status": "ready" if overall_healthy else "not_ready",
            "checks": checks
        }
    
    @app.get("/health/live", tags=["Health"])
    async def liveness_check():
        """
        Liveness check endpoint.
        
        Simple check that the application is running.
        Used by Kubernetes liveness probes.
        """
        return {"status": "alive"}
    
    @app.get("/", tags=["Root"])
    async def root():
        """Root endpoint with API information."""
        return {
            "name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "description": "AI-Powered Cybersecurity Threat Intelligence Platform",
            "docs_url": "/docs" if settings.DEBUG else None,
            "api_prefix": settings.API_V1_PREFIX,
            "health_check": "/health"
        }


# ===================
# Application Instance
# ===================

app = create_application()


# ===================
# Development Server
# ===================

if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "app.main:app",
        host=settings.HOST,
        port=settings.PORT,
        reload=settings.DEBUG,
        workers=1 if settings.DEBUG else settings.WORKERS,
        log_level=settings.LOG_LEVEL.lower(),
    )
