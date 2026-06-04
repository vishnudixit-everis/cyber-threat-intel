"""
CVE (Common Vulnerabilities and Exposures) API Endpoints
=========================================================
Endpoints for vulnerability management and analysis.

Endpoints:
- GET /cves - List CVEs
- POST /cves/search - Search CVEs
- GET /cves/{cve_id} - Get CVE details
- POST /cves/{cve_id}/assess - AI vulnerability assessment
"""

from typing import List, Optional
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_
from pydantic import BaseModel, Field

from app.core.logging import get_logger
from app.core.security import get_current_user_token, TokenPayload, PermissionChecker, Permission
from app.db.session import get_db
from app.models.cve import CVE

logger = get_logger(__name__)
router = APIRouter()


# ===================
# Pydantic Models
# ===================

class CVEBase(BaseModel):
    cve_id: str
    title: str
    description: str
    severity: str
    cvss_score: Optional[float] = None
    
    model_config = {"from_attributes": True}


class CVEResponse(CVEBase):
    id: str
    published_date: Optional[datetime] = None
    modified_date: Optional[datetime] = None
    affected_products: List[str] = []
    cwe_ids: List[str] = []
    references: List[str] = []
    has_exploit: bool = False
    in_kev: bool = False
    epss_score: Optional[float] = None


class CVEListResponse(BaseModel):
    cves: List[CVEResponse]
    total: int
    page: int
    page_size: int


class CVESearchRequest(BaseModel):
    query: str = Field(min_length=1)
    severity: Optional[str] = None
    min_cvss: Optional[float] = Field(None, ge=0, le=10)
    max_cvss: Optional[float] = Field(None, ge=0, le=10)
    has_exploit: Optional[bool] = None
    in_kev: Optional[bool] = None
    product: Optional[str] = None
    vendor: Optional[str] = None


class CVEAssessRequest(BaseModel):
    asset_context: Optional[str] = None
    include_mitigations: bool = True
    include_detection: bool = True


class CVEAssessResponse(BaseModel):
    cve_id: str
    risk_assessment: dict
    impact_analysis: str
    exploitability: dict
    mitigations: List[dict] = []
    detection_strategies: List[str] = []
    remediation_priority: str
    confidence: float
    assessed_at: datetime


# ===================
# List CVEs
# ===================

@router.get(
    "",
    response_model=CVEListResponse,
    summary="List CVEs"
)
async def list_cves(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_VULNERABILITIES])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    min_cvss: Optional[float] = Query(None, ge=0, le=10),
    has_exploit: Optional[bool] = None,
    in_kev: Optional[bool] = None,
):
    """
    List CVE records with filtering and pagination.
    
    - **severity**: Filter by severity (critical, high, medium, low)
    - **min_cvss**: Minimum CVSS score
    - **has_exploit**: Filter by exploit availability
    - **in_kev**: Filter by KEV (Known Exploited Vulnerabilities) list
    """
    query = select(CVE).where(CVE.is_deleted == False)
    
    if severity:
        query = query.where(CVE.severity == severity)
    if min_cvss is not None:
        query = query.where(CVE.cvss_score >= min_cvss)
    if has_exploit is not None:
        query = query.where(CVE.has_exploit == has_exploit)
    if in_kev is not None:
        query = query.where(CVE.in_kev == in_kev)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()
    
    # Apply pagination
    query = query.order_by(CVE.cvss_score.desc().nullslast())
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    
    result = await db.execute(query)
    cves = result.scalars().all()
    
    return CVEListResponse(
        cves=[CVEResponse.model_validate(c) for c in cves],
        total=total,
        page=page,
        page_size=page_size
    )


# ===================
# Search CVEs
# ===================

@router.post(
    "/search",
    response_model=CVEListResponse,
    summary="Search CVEs"
)
async def search_cves(
    search_request: CVESearchRequest,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_VULNERABILITIES])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
):
    """
    Search CVEs with advanced filters.
    
    - Supports full-text search on title and description
    - Filter by severity, CVSS range, exploit availability
    - Filter by product and vendor
    """
    query = select(CVE).where(CVE.is_deleted == False)
    
    # Text search
    search_filter = or_(
        CVE.cve_id.ilike(f"%{search_request.query}%"),
        CVE.title.ilike(f"%{search_request.query}%"),
        CVE.description.ilike(f"%{search_request.query}%")
    )
    query = query.where(search_filter)
    
    # Apply filters
    if search_request.severity:
        query = query.where(CVE.severity == search_request.severity)
    if search_request.min_cvss is not None:
        query = query.where(CVE.cvss_score >= search_request.min_cvss)
    if search_request.max_cvss is not None:
        query = query.where(CVE.cvss_score <= search_request.max_cvss)
    if search_request.has_exploit is not None:
        query = query.where(CVE.has_exploit == search_request.has_exploit)
    if search_request.in_kev is not None:
        query = query.where(CVE.in_kev == search_request.in_kev)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()
    
    # Pagination
    query = query.order_by(CVE.cvss_score.desc().nullslast())
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    
    result = await db.execute(query)
    cves = result.scalars().all()
    
    return CVEListResponse(
        cves=[CVEResponse.model_validate(c) for c in cves],
        total=total,
        page=page,
        page_size=page_size
    )


# ===================
# Get CVE Details
# ===================

@router.get(
    "/{cve_id}",
    response_model=CVEResponse,
    summary="Get CVE details"
)
async def get_cve(
    cve_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_VULNERABILITIES])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get detailed information about a specific CVE.
    """
    # Try by ID first, then by CVE ID string
    result = await db.execute(
        select(CVE).where(
            and_(
                or_(
                    CVE.id == cve_id,
                    CVE.cve_id == cve_id.upper()
                ),
                CVE.is_deleted == False
            )
        )
    )
    cve = result.scalar_one_or_none()
    
    if not cve:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="CVE not found"
        )
    
    return CVEResponse.model_validate(cve)


# ===================
# AI Vulnerability Assessment
# ===================

@router.post(
    "/{cve_id}/assess",
    response_model=CVEAssessResponse,
    summary="AI vulnerability assessment"
)
async def assess_cve(
    cve_id: str,
    assess_request: CVEAssessRequest,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_VULNERABILITIES])),
    db: AsyncSession = Depends(get_db),
):
    """
    Perform AI-powered vulnerability assessment.
    
    Uses multi-agent AI system to:
    - Assess risk based on context
    - Analyze potential impact
    - Generate mitigation strategies
    - Recommend detection approaches
    """
    from app.agents.vulnerability_agent import VulnerabilityAnalysisAgent
    
    result = await db.execute(
        select(CVE).where(
            and_(
                or_(
                    CVE.id == cve_id,
                    CVE.cve_id == cve_id.upper()
                ),
                CVE.is_deleted == False
            )
        )
    )
    cve = result.scalar_one_or_none()
    
    if not cve:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="CVE not found"
        )
    
    try:
        # Run AI assessment
        agent = VulnerabilityAnalysisAgent()
        
        assessment_result = await agent.analyze(
            cve_id=cve.cve_id,
            description=cve.description,
            cvss_score=cve.cvss_score,
            asset_context=assess_request.asset_context
        )
        
        # Update CVE with assessment
        cve.ai_assessment = assessment_result
        await db.commit()
        
        return CVEAssessResponse(
            cve_id=cve.cve_id,
            risk_assessment={
                "overall_risk": assessment_result.get("risk_level", "medium"),
                "exploitability_score": assessment_result.get("exploitability", 0.5),
                "impact_score": cve.cvss_score or 5.0
            },
            impact_analysis=assessment_result.get("impact_analysis", ""),
            exploitability={
                "has_exploit": cve.has_exploit,
                "exploit_maturity": assessment_result.get("exploit_maturity", "unknown"),
                "attack_complexity": assessment_result.get("attack_complexity", "medium")
            },
            mitigations=assessment_result.get("mitigations", []) if assess_request.include_mitigations else [],
            detection_strategies=assessment_result.get("detection", []) if assess_request.include_detection else [],
            remediation_priority=assessment_result.get("priority", "medium"),
            confidence=assessment_result.get("confidence", 0.7),
            assessed_at=datetime.now(timezone.utc)
        )
        
    except Exception as e:
        logger.error(f"CVE assessment failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Assessment failed: {str(e)}"
        )


# ===================
# Sync CVEs from NVD
# ===================

@router.post(
    "/sync",
    summary="Sync CVEs from NVD"
)
async def sync_cves(
    token: TokenPayload = Depends(PermissionChecker([Permission.ADMIN])),
    days_back: int = Query(7, ge=1, le=90),
):
    """
    Trigger CVE sync from NVD (National Vulnerability Database).
    
    This is an admin-only operation that queues a background task.
    """
    # Would trigger Celery task in production
    return {
        "status": "queued",
        "message": f"CVE sync queued for last {days_back} days",
        "task_id": "task-sync-cve-" + datetime.now().strftime("%Y%m%d%H%M%S")
    }


# ===================
# CVE Statistics
# ===================

@router.get(
    "/stats/overview",
    summary="Get CVE statistics"
)
async def get_cve_stats(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_VULNERABILITIES])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get aggregated CVE statistics.
    """
    # Total CVEs
    total_result = await db.execute(
        select(func.count()).where(CVE.is_deleted == False)
    )
    total = total_result.scalar_one()
    
    # By severity
    severity_query = select(
        CVE.severity,
        func.count()
    ).where(CVE.is_deleted == False).group_by(CVE.severity)
    
    severity_result = await db.execute(severity_query)
    by_severity = {row[0]: row[1] for row in severity_result}
    
    # With exploits
    exploit_result = await db.execute(
        select(func.count()).where(
            and_(
                CVE.is_deleted == False,
                CVE.has_exploit == True
            )
        )
    )
    with_exploits = exploit_result.scalar_one()
    
    # In KEV
    kev_result = await db.execute(
        select(func.count()).where(
            and_(
                CVE.is_deleted == False,
                CVE.in_kev == True
            )
        )
    )
    in_kev = kev_result.scalar_one()
    
    # Average CVSS
    avg_cvss = await db.execute(
        select(func.avg(CVE.cvss_score)).where(CVE.is_deleted == False)
    )
    
    return {
        "total": total,
        "by_severity": by_severity,
        "with_exploits": with_exploits,
        "in_kev": in_kev,
        "avg_cvss": float(avg_cvss.scalar_one() or 0)
    }
