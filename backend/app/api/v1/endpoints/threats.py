"""
Threat Intelligence API Endpoints
=================================
Endpoints for threat data management and AI analysis.

Endpoints:
- GET /threats - List threats
- POST /threats - Create threat
- GET /threats/{id} - Get threat details
- POST /threats/{id}/analyze - AI analysis
- GET /threats/stats - Threat statistics
"""

from typing import List, Optional
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_

from app.core.logging import get_logger
from app.core.security import get_current_user_token, TokenPayload, PermissionChecker, Permission
from app.db.session import get_db
from app.schemas.threat import (
    ThreatCreate,
    ThreatUpdate,
    ThreatResponse,
    ThreatDetailResponse,
    ThreatListResponse,
    ThreatAnalysisRequest,
    ThreatAnalysisResponse,
    ThreatStatsResponse,
    ThreatSeverity,
    ThreatCategory,
    ThreatStatus,
)
from app.models.threat import Threat

logger = get_logger(__name__)
router = APIRouter()


# ===================
# List Threats
# ===================

@router.get(
    "",
    response_model=ThreatListResponse,
    summary="List threats"
)
async def list_threats(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[ThreatSeverity] = None,
    category: Optional[ThreatCategory] = None,
    status_filter: Optional[ThreatStatus] = Query(None, alias="status"),
    search: Optional[str] = None,
    sort_by: str = "created_at",
    sort_order: str = "desc",
):
    """
    List threat intelligence records with filtering and pagination.
    
    - **page**: Page number (starting from 1)
    - **page_size**: Number of items per page (max 100)
    - **severity**: Filter by severity level
    - **category**: Filter by threat category
    - **status**: Filter by threat status
    - **search**: Search in title and description
    """
    # Build query
    query = select(Threat).where(Threat.is_deleted == False)
    
    # Apply filters
    if severity:
        query = query.where(Threat.severity == severity.value)
    if category:
        query = query.where(Threat.category == category.value)
    if status_filter:
        query = query.where(Threat.status == status_filter.value)
    if search:
        search_filter = or_(
            Threat.title.ilike(f"%{search}%"),
            Threat.description.ilike(f"%{search}%")
        )
        query = query.where(search_filter)
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()
    
    # Apply sorting
    sort_column = getattr(Threat, sort_by, Threat.created_at)
    if sort_order == "desc":
        query = query.order_by(sort_column.desc())
    else:
        query = query.order_by(sort_column.asc())
    
    # Apply pagination
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    
    # Execute
    result = await db.execute(query)
    threats = result.scalars().all()
    
    return ThreatListResponse(
        threats=[ThreatResponse.model_validate(t) for t in threats],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size
    )


# ===================
# Create Threat
# ===================

@router.post(
    "",
    response_model=ThreatResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create new threat"
)
async def create_threat(
    threat_data: ThreatCreate,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Create a new threat intelligence record.
    
    - **title**: Threat title/name
    - **description**: Detailed description
    - **severity**: Severity level
    - **category**: Threat category
    """
    new_threat = Threat(
        title=threat_data.title,
        description=threat_data.description,
        severity=threat_data.severity.value,
        category=threat_data.category.value,
        source_url=threat_data.source_url,
        source_name=threat_data.source_name,
        mitre_tactics=threat_data.mitre_tactics,
        mitre_techniques=threat_data.mitre_techniques,
        tags=threat_data.tags,
        raw_data=threat_data.raw_data,
    )
    
    db.add(new_threat)
    await db.commit()
    await db.refresh(new_threat)
    
    logger.info(f"Created threat: {new_threat.id}")
    
    return new_threat


# ===================
# Get Threat Details
# ===================

@router.get(
    "/{threat_id}",
    response_model=ThreatDetailResponse,
    summary="Get threat details"
)
async def get_threat(
    threat_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get detailed information about a specific threat.
    """
    result = await db.execute(
        select(Threat).where(
            and_(
                Threat.id == threat_id,
                Threat.is_deleted == False
            )
        )
    )
    threat = result.scalar_one_or_none()
    
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat not found"
        )
    
    # Get IOC count
    # ioc_count = await db.execute(select(func.count()).where(IOC.threat_id == threat_id))
    ioc_count = 0  # Placeholder
    
    response = ThreatDetailResponse.model_validate(threat)
    response.ioc_count = ioc_count
    
    return response


# ===================
# Update Threat
# ===================

@router.put(
    "/{threat_id}",
    response_model=ThreatResponse,
    summary="Update threat"
)
async def update_threat(
    threat_id: str,
    threat_data: ThreatUpdate,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Update an existing threat record.
    """
    result = await db.execute(
        select(Threat).where(
            and_(
                Threat.id == threat_id,
                Threat.is_deleted == False
            )
        )
    )
    threat = result.scalar_one_or_none()
    
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat not found"
        )
    
    # Update fields
    update_data = threat_data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        if hasattr(threat, field):
            setattr(threat, field, value.value if hasattr(value, 'value') else value)
    
    await db.commit()
    await db.refresh(threat)
    
    return threat


# ===================
# AI Analysis
# ===================

@router.post(
    "/{threat_id}/analyze",
    response_model=ThreatAnalysisResponse,
    summary="AI threat analysis"
)
async def analyze_threat(
    threat_id: str,
    analysis_request: ThreatAnalysisRequest,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Perform AI-powered analysis on a threat.
    
    Uses multi-agent AI system to:
    - Assess severity and impact
    - Map to MITRE ATT&CK framework
    - Generate recommendations
    - Identify related threats
    """
    from app.agents.crew.threat_intel_crew import ThreatIntelCrew
    
    result = await db.execute(
        select(Threat).where(
            and_(
                Threat.id == threat_id,
                Threat.is_deleted == False
            )
        )
    )
    threat = result.scalar_one_or_none()
    
    if not threat:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Threat not found"
        )
    
    # Prepare threat data for analysis
    threat_data = {
        "title": threat.title,
        "description": threat.description,
        "severity": threat.severity,
        "category": threat.category,
        "tags": threat.tags or [],
        "raw_data": threat.raw_data or {}
    }
    
    try:
        # Run AI analysis
        crew = ThreatIntelCrew(verbose=False)
        analysis_result = await crew.analyze_threat(
            threat_data=threat_data,
            include_vulnerabilities=analysis_request.include_mitre_mapping,
            include_response_plan=analysis_request.include_recommendations
        )
        
        # Update threat with AI analysis
        threat.ai_analysis = analysis_result.get("analysis", {})
        threat.ai_summary = analysis_result.get("analysis", {}).get("summary", "")
        threat.status = ThreatStatus.ANALYZED.value
        
        await db.commit()
        
        return ThreatAnalysisResponse(
            threat_id=threat_id,
            severity_assessment=analysis_result.get("analysis", {}).get("severity_assessment", {}),
            impact_analysis=analysis_result.get("analysis", {}).get("impact_analysis", ""),
            mitre_mapping=analysis_result.get("analysis", {}).get("mitre_mapping"),
            recommendations=analysis_result.get("analysis", {}).get("recommendations", []),
            confidence=analysis_result.get("analysis", {}).get("confidence", 0.5),
            analysis_timestamp=datetime.now(timezone.utc)
        )
        
    except Exception as e:
        logger.error(f"Threat analysis failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Analysis failed: {str(e)}"
        )


# ===================
# Threat Statistics
# ===================

@router.get(
    "/stats/overview",
    response_model=ThreatStatsResponse,
    summary="Get threat statistics"
)
async def get_threat_stats(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get aggregated threat statistics for dashboards.
    """
    from datetime import timedelta
    
    now = datetime.now(timezone.utc)
    
    # Total threats
    total_result = await db.execute(
        select(func.count()).where(Threat.is_deleted == False)
    )
    total_threats = total_result.scalar_one()
    
    # Threats by severity
    severity_query = select(
        Threat.severity,
        func.count()
    ).where(Threat.is_deleted == False).group_by(Threat.severity)
    
    severity_result = await db.execute(severity_query)
    threats_by_severity = {row[0]: row[1] for row in severity_result}
    
    # Threats by category
    category_query = select(
        Threat.category,
        func.count()
    ).where(Threat.is_deleted == False).group_by(Threat.category)
    
    category_result = await db.execute(category_query)
    threats_by_category = {row[0]: row[1] for row in category_result}
    
    # Threats by status
    status_query = select(
        Threat.status,
        func.count()
    ).where(Threat.is_deleted == False).group_by(Threat.status)
    
    status_result = await db.execute(status_query)
    threats_by_status = {row[0]: row[1] for row in status_result}
    
    # Threats in time periods
    threats_24h = await db.execute(
        select(func.count()).where(
            and_(
                Threat.is_deleted == False,
                Threat.created_at >= now - timedelta(hours=24)
            )
        )
    )
    
    threats_7d = await db.execute(
        select(func.count()).where(
            and_(
                Threat.is_deleted == False,
                Threat.created_at >= now - timedelta(days=7)
            )
        )
    )
    
    threats_30d = await db.execute(
        select(func.count()).where(
            and_(
                Threat.is_deleted == False,
                Threat.created_at >= now - timedelta(days=30)
            )
        )
    )
    
    # Average risk score
    avg_risk = await db.execute(
        select(func.avg(Threat.risk_score)).where(Threat.is_deleted == False)
    )
    
    return ThreatStatsResponse(
        total_threats=total_threats,
        threats_by_severity=threats_by_severity,
        threats_by_category=threats_by_category,
        threats_by_status=threats_by_status,
        threats_last_24h=threats_24h.scalar_one() or 0,
        threats_last_7d=threats_7d.scalar_one() or 0,
        threats_last_30d=threats_30d.scalar_one() or 0,
        avg_risk_score=float(avg_risk.scalar_one() or 0),
        top_mitre_techniques=[]  # Would need aggregation query
    )
