"""
Core Configuration Module
=========================
Centralized configuration management using Pydantic Settings.

Purpose:
- Environment variable management
- Type-safe configuration
- Default values and validation
- Secrets handling

Security Considerations:
- Never log sensitive values
- Use environment variables for secrets
- Validate all configuration values
"""

from functools import lru_cache
from typing import Any, List, Optional

from pydantic import AnyHttpUrl, PostgresDsn, field_validator, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application settings with environment variable support.
    
    All settings can be overridden via environment variables.
    Sensitive values use SecretStr for secure handling.
    """
    
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore"
    )
    
    # ===================
    # Application Settings
    # ===================
    APP_NAME: str = "Cyber Threat Intelligence Platform"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    ENVIRONMENT: str = "production"
    API_V1_PREFIX: str = "/api/v1"
    
    # ===================
    # Server Settings
    # ===================
    HOST: str = "0.0.0.0"
    PORT: int = 8000
    WORKERS: int = 4
    
    # ===================
    # Security Settings
    # ===================
    SECRET_KEY: SecretStr
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    
    # CORS Settings
    ALLOWED_ORIGINS: List[str] = ["http://localhost:3000"]
    ALLOWED_HOSTS: List[str] = ["*"]
    
    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 60
    RATE_LIMIT_BURST: int = 100
    
    # ===================
    # Database Settings
    # ===================
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_USER: str = "postgres"
    POSTGRES_PASSWORD: SecretStr
    POSTGRES_DB: str = "cyber_threat_intel"
    
    # Connection Pool Settings
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 30
    DB_POOL_TIMEOUT: int = 30
    DB_POOL_RECYCLE: int = 1800
    
    @property
    def DATABASE_URL(self) -> str:
        """Construct PostgreSQL connection URL."""
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:"
            f"{self.POSTGRES_PASSWORD.get_secret_value()}@"
            f"{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/"
            f"{self.POSTGRES_DB}"
        )
    
    @property
    def SYNC_DATABASE_URL(self) -> str:
        """Construct synchronous PostgreSQL connection URL for migrations."""
        return (
            f"postgresql://{self.POSTGRES_USER}:"
            f"{self.POSTGRES_PASSWORD.get_secret_value()}@"
            f"{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/"
            f"{self.POSTGRES_DB}"
        )
    
    # ===================
    # Redis Settings
    # ===================
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: Optional[SecretStr] = None
    REDIS_DB: int = 0
    REDIS_SSL: bool = False
    
    @property
    def REDIS_URL(self) -> str:
        """Construct Redis connection URL."""
        password = ""
        if self.REDIS_PASSWORD:
            password = f":{self.REDIS_PASSWORD.get_secret_value()}@"
        protocol = "rediss" if self.REDIS_SSL else "redis"
        return f"{protocol}://{password}{self.REDIS_HOST}:{self.REDIS_PORT}/{self.REDIS_DB}"
    
    # ===================
    # Celery Settings
    # ===================
    CELERY_BROKER_URL: Optional[str] = None
    CELERY_RESULT_BACKEND: Optional[str] = None
    
    @property
    def celery_broker(self) -> str:
        """Get Celery broker URL, defaults to Redis."""
        return self.CELERY_BROKER_URL or self.REDIS_URL
    
    @property
    def celery_backend(self) -> str:
        """Get Celery result backend URL, defaults to Redis."""
        return self.CELERY_RESULT_BACKEND or self.REDIS_URL
    
    # ===================
    # AI/LLM Settings
    # ===================
    GROQ_API_KEY: SecretStr
    GROQ_MODEL: str = "llama-3.3-70b-versatile"
    GROQ_MAX_TOKENS: int = 4096
    GROQ_TEMPERATURE: float = 0.1
    
    # EXA API for threat intelligence search
    EXA_API_KEY: Optional[SecretStr] = None
    
    # OpenAI (fallback/embeddings)
    OPENAI_API_KEY: Optional[SecretStr] = None
    
    # ===================
    # RAG Settings
    # ===================
    VECTOR_DB_TYPE: str = "faiss"  # faiss, qdrant, chroma
    VECTOR_DB_PATH: str = "./data/vectordb"
    EMBEDDING_MODEL: str = "sentence-transformers/all-MiniLM-L6-v2"
    EMBEDDING_DIMENSION: int = 384
    
    # Chunking Settings
    CHUNK_SIZE: int = 1000
    CHUNK_OVERLAP: int = 200
    
    # Retrieval Settings
    TOP_K_RESULTS: int = 5
    SIMILARITY_THRESHOLD: float = 0.7
    ENABLE_RERANKING: bool = True
    
    # Qdrant Settings (if using Qdrant)
    QDRANT_HOST: str = "localhost"
    QDRANT_PORT: int = 6333
    QDRANT_API_KEY: Optional[SecretStr] = None
    QDRANT_COLLECTION_NAME: str = "cyber_intel_embeddings"
    
    # ===================
    # External APIs
    # ===================
    NVD_API_KEY: Optional[SecretStr] = None
    MITRE_ATTACK_URL: str = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    CISA_KEV_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    
    # Threat Feeds
    ALIENVAULT_OTX_KEY: Optional[SecretStr] = None
    VIRUSTOTAL_API_KEY: Optional[SecretStr] = None
    SHODAN_API_KEY: Optional[SecretStr] = None
    
    # ===================
    # WebSocket Settings
    # ===================
    WS_MESSAGE_QUEUE_SIZE: int = 1000
    WS_HEARTBEAT_INTERVAL: int = 30
    WS_CONNECTION_TIMEOUT: int = 60
    
    # ===================
    # Logging Settings
    # ===================
    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "json"  # json, text
    LOG_FILE_PATH: str = "./logs/app.log"
    ENABLE_ACCESS_LOG: bool = True
    
    # ===================
    # Monitoring Settings
    # ===================
    ENABLE_METRICS: bool = True
    METRICS_PORT: int = 9090
    ENABLE_TRACING: bool = True
    JAEGER_HOST: str = "localhost"
    JAEGER_PORT: int = 6831
    
    # ===================
    # Security Headers
    # ===================
    ENABLE_SECURITY_HEADERS: bool = True
    CONTENT_SECURITY_POLICY: str = "default-src 'self'"
    
    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_origins(cls, v: Any) -> List[str]:
        """Parse ALLOWED_ORIGINS from comma-separated string or list."""
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",")]
        return v
    
    @field_validator("ENVIRONMENT")
    @classmethod
    def validate_environment(cls, v: str) -> str:
        """Validate environment value."""
        allowed = {"development", "staging", "production", "testing"}
        if v.lower() not in allowed:
            raise ValueError(f"ENVIRONMENT must be one of: {allowed}")
        return v.lower()


@lru_cache()
def get_settings() -> Settings:
    """
    Get cached settings instance.
    
    Uses LRU cache to ensure settings are only loaded once.
    Call get_settings.cache_clear() to reload settings.
    """
    return Settings()


# Convenience function for dependency injection
def get_config() -> Settings:
    """Get settings for FastAPI dependency injection."""
    return get_settings()
