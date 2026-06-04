"""
Reports API Endpoints
=====================
Endpoints for threat intelligence report management.

Endpoints:
- GET /reports - List reports
- POST /reports - Create report
- GET /reports/{id} - Get report details
- POST /reports/generate - AI-generated report
- GET /reports/{id}/download - Download report
"""

from typing import List, Optional
from datetime import datetime, timezone
import json

from fastapi import APIRouter, Depends, HTTPException, status, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_
from pydantic import BaseModel, Field

from app.core.logging import get_logger
from app.core.security import get_current_user_token, TokenPayload, PermissionChecker, Permission
from app.db.session import get_db
from app.schemas.report import (
    ReportCreate,
    ReportUpdate,
    ReportResponse,
    ReportDetailResponse,
    ReportListResponse,
    ReportGenerateRequest,
    ReportType,
    ReportStatus,
)
from app.models.report import Report

logger = get_logger(__name__)
router = APIRouter()


# ===================
# List Reports
# ===================

@router.get(
    "",
    response_model=ReportListResponse,
    summary="List reports"
)
async def list_reports(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_REPORTS])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    report_type: Optional[ReportType] = None,
    status_filter: Optional[ReportStatus] = Query(None, alias="status"),
    search: Optional[str] = None,
):
    """
    List threat intelligence reports with filtering and pagination.
    
    - **report_type**: Filter by report type
    - **status**: Filter by status (draft, published, archived)
    - **search**: Search in title
    """
    query = select(Report).where(Report.is_deleted == False)
    
    if report_type:
        query = query.where(Report.report_type == report_type.value)
    if status_filter:
        query = query.where(Report.status == status_filter.value)
    if search:
        query = query.where(Report.title.ilike(f"%{search}%"))
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()
    
    # Apply pagination
    query = query.order_by(Report.created_at.desc())
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    
    result = await db.execute(query)
    reports = result.scalars().all()
    
    return ReportListResponse(
        reports=[ReportResponse.model_validate(r) for r in reports],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size
    )


# ===================
# Create Report
# ===================

@router.post(
    "",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create report"
)
async def create_report(
    report_data: ReportCreate,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Create a new threat intelligence report.
    """
    new_report = Report(
        title=report_data.title,
        report_type=report_data.report_type.value,
        summary=report_data.summary,
        content=report_data.content,
        threat_ids=report_data.threat_ids or [],
        ioc_ids=report_data.ioc_ids or [],
        cve_ids=report_data.cve_ids or [],
        tags=report_data.tags or [],
        tlp_level=report_data.tlp_level,
        author_id=token.sub,
    )
    
    db.add(new_report)
    await db.commit()
    await db.refresh(new_report)
    
    logger.info(f"Created report: {new_report.id}")
    
    return new_report


# ===================
# Get Report Details
# ===================

@router.get(
    "/{report_id}",
    response_model=ReportDetailResponse,
    summary="Get report details"
)
async def get_report(
    report_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get detailed information about a specific report.
    """
    result = await db.execute(
        select(Report).where(
            and_(
                Report.id == report_id,
                Report.is_deleted == False
            )
        )
    )
    report = result.scalar_one_or_none()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    return ReportDetailResponse.model_validate(report)


# ===================
# Update Report
# ===================

@router.put(
    "/{report_id}",
    response_model=ReportResponse,
    summary="Update report"
)
async def update_report(
    report_id: str,
    report_data: ReportUpdate,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Update an existing report.
    """
    result = await db.execute(
        select(Report).where(
            and_(
                Report.id == report_id,
                Report.is_deleted == False
            )
        )
    )
    report = result.scalar_one_or_none()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    # Update fields
    update_data = report_data.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        if hasattr(report, field):
            setattr(report, field, value.value if hasattr(value, 'value') else value)
    
    await db.commit()
    await db.refresh(report)
    
    return report


# ===================
# AI-Generated Report
# ===================

@router.post(
    "/generate",
    response_model=ReportResponse,
    summary="Generate AI report"
)
async def generate_report(
    generate_request: ReportGenerateRequest,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Generate an AI-powered threat intelligence report.
    
    The AI will:
    - Analyze specified threats, IOCs, and CVEs
    - Generate executive summary
    - Provide tactical recommendations
    - Create formatted report content
    """
    from app.agents.crew.threat_intel_crew import ThreatIntelCrew
    
    try:
        # Gather data for report
        threat_data = []
        ioc_data = []
        cve_data = []
        
        # Fetch threats
        if generate_request.threat_ids:
            from app.models.threat import Threat
            result = await db.execute(
                select(Threat).where(Threat.id.in_(generate_request.threat_ids))
            )
            threats = result.scalars().all()
            threat_data = [
                {"title": t.title, "description": t.description, "severity": t.severity}
                for t in threats
            ]
        
        # Generate report using AI
        crew = ThreatIntelCrew(verbose=False)
        
        # Compile context for AI
        context = {
            "report_type": generate_request.report_type.value,
            "threats": threat_data,
            "iocs": ioc_data,
            "cves": cve_data,
            "date_range": {
                "start": generate_request.date_range_start.isoformat() if generate_request.date_range_start else None,
                "end": generate_request.date_range_end.isoformat() if generate_request.date_range_end else None
            },
            "focus_areas": generate_request.focus_areas or []
        }
        
        # Generate report content
        report_result = await crew.generate_report(context=context)
        
        # Create report
        new_report = Report(
            title=generate_request.title or f"AI-Generated {generate_request.report_type.value.title()} Report",
            report_type=generate_request.report_type.value,
            summary=report_result.get("executive_summary", ""),
            content=report_result.get("full_content", ""),
            threat_ids=generate_request.threat_ids or [],
            ioc_ids=generate_request.ioc_ids or [],
            cve_ids=generate_request.cve_ids or [],
            tags=["ai-generated"] + (generate_request.focus_areas or []),
            tlp_level=generate_request.tlp_level or "amber",
            author_id=token.sub,
            ai_generated=True,
            ai_metadata=report_result.get("metadata", {})
        )
        
        db.add(new_report)
        await db.commit()
        await db.refresh(new_report)
        
        logger.info(f"Generated AI report: {new_report.id}")
        
        return new_report
        
    except Exception as e:
        logger.error(f"Report generation failed: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Report generation failed: {str(e)}"
        )


# ===================
# Download Report
# ===================

@router.get(
    "/{report_id}/download",
    summary="Download report"
)
async def download_report(
    report_id: str,
    format: str = Query("json", regex="^(json|markdown|pdf)$"),
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Download report in specified format.
    
    Formats:
    - json: JSON format
    - markdown: Markdown format
    - pdf: PDF document (requires additional processing)
    """
    result = await db.execute(
        select(Report).where(
            and_(
                Report.id == report_id,
                Report.is_deleted == False
            )
        )
    )
    report = result.scalar_one_or_none()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    if format == "json":
        content = json.dumps({
            "id": str(report.id),
            "title": report.title,
            "type": report.report_type,
            "summary": report.summary,
            "content": report.content,
            "created_at": report.created_at.isoformat(),
            "tlp_level": report.tlp_level
        }, indent=2)
        
        return StreamingResponse(
            iter([content]),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename={report.title.replace(' ', '_')}.json"
            }
        )
    
    elif format == "markdown":
        content = f"""# {report.title}

**Type:** {report.report_type}  
**TLP:** {report.tlp_level.upper()}  
**Date:** {report.created_at.strftime('%Y-%m-%d')}

## Executive Summary

{report.summary}

## Report Content

{report.content}

---
*Generated by AI-Powered Cybersecurity Threat Intelligence System*
"""
        return StreamingResponse(
            iter([content]),
            media_type="text/markdown",
            headers={
                "Content-Disposition": f"attachment; filename={report.title.replace(' ', '_')}.md"
            }
        )
    
    else:  # PDF
        # PDF generation would require additional libraries like reportlab or weasyprint
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="PDF export not yet implemented"
        )


# ===================
# Publish Report
# ===================

@router.post(
    "/{report_id}/publish",
    response_model=ReportResponse,
    summary="Publish report"
)
async def publish_report(
    report_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Publish a draft report.
    """
    result = await db.execute(
        select(Report).where(
            and_(
                Report.id == report_id,
                Report.is_deleted == False
            )
        )
    )
    report = result.scalar_one_or_none()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    report.status = "published"
    report.published_at = datetime.now(timezone.utc)
    
    await db.commit()
    await db.refresh(report)
    
    logger.info(f"Published report: {report_id}")
    
    return report


# ===================
# Delete Report
# ===================

@router.delete(
    "/{report_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete report"
)
async def delete_report(
    report_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_REPORTS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Soft delete a report.
    """
    result = await db.execute(
        select(Report).where(
            and_(
                Report.id == report_id,
                Report.is_deleted == False
            )
        )
    )
    report = result.scalar_one_or_none()
    
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found"
        )
    
    report.is_deleted = True
    await db.commit()
    
    logger.info(f"Deleted report: {report_id}")
