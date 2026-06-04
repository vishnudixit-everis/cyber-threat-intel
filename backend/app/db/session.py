"""
Database Session Module
=======================
Async database session management with connection pooling.

Purpose:
- Create async database engine
- Manage session lifecycle
- Provide connection pooling
- Handle transaction management

Performance Optimizations:
- Connection pooling with configurable size
- Prepared statement caching
- Connection recycling
- Async operations for non-blocking I/O
"""

from contextlib import asynccontextmanager
from typing import AsyncGenerator, Optional

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    AsyncEngine,
    create_async_engine,
    async_sessionmaker
)
from sqlalchemy.pool import QueuePool
from sqlalchemy import event, text

from app.core.config import get_settings
from app.core.logging import get_logger

settings = get_settings()
logger = get_logger(__name__)


# ===================
# Engine Configuration
# ===================

def create_engine() -> AsyncEngine:
    """
    Create async database engine with optimized settings.
    
    Returns:
        Configured AsyncEngine instance
    """
    engine = create_async_engine(
        settings.DATABASE_URL,
        # Connection Pool Settings
        poolclass=QueuePool,
        pool_size=settings.DB_POOL_SIZE,
        max_overflow=settings.DB_MAX_OVERFLOW,
        pool_timeout=settings.DB_POOL_TIMEOUT,
        pool_recycle=settings.DB_POOL_RECYCLE,
        pool_pre_ping=True,  # Verify connections before use
        
        # Performance Settings
        echo=settings.DEBUG,  # SQL logging in debug mode
        echo_pool=settings.DEBUG,
        
        # Connection Arguments
        connect_args={
            "server_settings": {
                "application_name": settings.APP_NAME,
                "statement_timeout": "30000",  # 30 seconds
            },
            "command_timeout": 60,
        },
        
        # Execution Options
        execution_options={
            "isolation_level": "READ COMMITTED"
        }
    )
    
    return engine


# Global engine instance
engine: Optional[AsyncEngine] = None


def get_engine() -> AsyncEngine:
    """Get or create the database engine."""
    global engine
    if engine is None:
        engine = create_engine()
    return engine


# ===================
# Session Factory
# ===================

def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """
    Create session factory with configured settings.
    
    Args:
        engine: Database engine
        
    Returns:
        Configured session factory
    """
    return async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
        autocommit=False
    )


# Global session factory
_session_factory: Optional[async_sessionmaker[AsyncSession]] = None


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Get or create the session factory."""
    global _session_factory
    if _session_factory is None:
        _session_factory = create_session_factory(get_engine())
    return _session_factory


# ===================
# Session Dependencies
# ===================

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """
    FastAPI dependency for database sessions.
    
    Provides a database session that is automatically closed
    after the request completes.
    
    Usage:
        @app.get("/items")
        async def get_items(db: AsyncSession = Depends(get_db)):
            result = await db.execute(select(Item))
            return result.scalars().all()
    """
    session_factory = get_session_factory()
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception as e:
            await session.rollback()
            logger.error(f"Database session error: {e}")
            raise
        finally:
            await session.close()


@asynccontextmanager
async def get_db_context() -> AsyncGenerator[AsyncSession, None]:
    """
    Context manager for database sessions outside of FastAPI.
    
    Usage:
        async with get_db_context() as db:
            result = await db.execute(select(User))
    """
    session_factory = get_session_factory()
    async with session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# ===================
# Transaction Management
# ===================

@asynccontextmanager
async def transaction(session: AsyncSession):
    """
    Context manager for explicit transaction management.
    
    Usage:
        async with transaction(db):
            await db.execute(insert(User).values(...))
            await db.execute(insert(Profile).values(...))
    """
    try:
        yield
        await session.commit()
    except Exception:
        await session.rollback()
        raise


async def execute_raw_sql(
    session: AsyncSession,
    sql: str,
    params: Optional[dict] = None
):
    """
    Execute raw SQL query.
    
    Use sparingly - prefer SQLAlchemy queries for type safety.
    
    Args:
        session: Database session
        sql: Raw SQL query
        params: Query parameters
        
    Returns:
        Query result
    """
    result = await session.execute(text(sql), params or {})
    return result


# ===================
# Health Check
# ===================

async def check_db_health() -> dict:
    """
    Check database connectivity and performance.
    
    Returns:
        Health status dictionary
    """
    import time
    
    try:
        start = time.perf_counter()
        
        async with get_db_context() as session:
            await session.execute(text("SELECT 1"))
        
        latency_ms = (time.perf_counter() - start) * 1000
        
        return {
            "status": "healthy",
            "latency_ms": round(latency_ms, 2),
            "pool_size": settings.DB_POOL_SIZE,
            "database": settings.POSTGRES_DB
        }
        
    except Exception as e:
        logger.error(f"Database health check failed: {e}")
        return {
            "status": "unhealthy",
            "error": str(e)
        }


# ===================
# Lifecycle Management
# ===================

async def init_db() -> None:
    """
    Initialize database connection on startup.
    
    Call this in FastAPI lifespan event.
    """
    logger.info("Initializing database connection...")
    
    engine = get_engine()
    
    # Test connection
    async with engine.begin() as conn:
        await conn.execute(text("SELECT 1"))
    
    logger.info(
        f"Database connected: {settings.POSTGRES_HOST}:{settings.POSTGRES_PORT}/"
        f"{settings.POSTGRES_DB}"
    )


async def close_db() -> None:
    """
    Close database connections on shutdown.
    
    Call this in FastAPI lifespan event.
    """
    global engine, _session_factory
    
    if engine:
        logger.info("Closing database connections...")
        await engine.dispose()
        engine = None
        _session_factory = None
        logger.info("Database connections closed")


# ===================
# Read Replica Support
# ===================

class DatabaseRouter:
    """
    Router for read/write splitting with read replicas.
    
    Usage:
        router = DatabaseRouter(
            write_engine=primary_engine,
            read_engines=[replica1_engine, replica2_engine]
        )
        
        # For writes
        async with router.writer() as session:
            await session.execute(insert(User).values(...))
        
        # For reads
        async with router.reader() as session:
            result = await session.execute(select(User))
    """
    
    def __init__(
        self,
        write_engine: AsyncEngine,
        read_engines: Optional[list[AsyncEngine]] = None
    ):
        self.write_engine = write_engine
        self.read_engines = read_engines or [write_engine]
        self._read_index = 0
        
        self._writer_factory = create_session_factory(write_engine)
        self._reader_factories = [
            create_session_factory(engine) for engine in self.read_engines
        ]
    
    def _get_next_reader(self) -> async_sessionmaker[AsyncSession]:
        """Round-robin read replica selection."""
        factory = self._reader_factories[self._read_index]
        self._read_index = (self._read_index + 1) % len(self._reader_factories)
        return factory
    
    @asynccontextmanager
    async def writer(self) -> AsyncGenerator[AsyncSession, None]:
        """Get a session for write operations."""
        async with self._writer_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise
    
    @asynccontextmanager
    async def reader(self) -> AsyncGenerator[AsyncSession, None]:
        """Get a session for read operations."""
        factory = self._get_next_reader()
        async with factory() as session:
            yield session
