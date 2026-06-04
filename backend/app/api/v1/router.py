"""
API V1 Router
=============
Main API router aggregating all v1 endpoints.
"""

from fastapi import APIRouter

from app.api.v1.endpoints import auth, threats, ioc, cve, reports, chat, dashboard

api_router = APIRouter()

# Authentication endpoints
api_router.include_router(
    auth.router,
    prefix="/auth",
    tags=["Authentication"]
)

# Threat intelligence endpoints
api_router.include_router(
    threats.router,
    prefix="/threats",
    tags=["Threat Intelligence"]
)

# IOC endpoints
api_router.include_router(
    ioc.router,
    prefix="/iocs",
    tags=["Indicators of Compromise"]
)

# CVE endpoints
api_router.include_router(
    cve.router,
    prefix="/cves",
    tags=["Vulnerabilities"]
)

# Report endpoints
api_router.include_router(
    reports.router,
    prefix="/reports",
    tags=["Reports"]
)

# AI Chat endpoints
api_router.include_router(
    chat.router,
    prefix="/chat",
    tags=["AI Chat"]
)

# Dashboard endpoints
api_router.include_router(
    dashboard.router,
    prefix="/dashboard",
    tags=["Dashboard"]
)
