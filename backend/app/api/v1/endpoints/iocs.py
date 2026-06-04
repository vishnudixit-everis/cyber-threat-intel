"""
IOC (Indicators of Compromise) API Endpoints
=============================================
Endpoints for IOC management and enrichment.

Endpoints:
- GET /iocs - List IOCs
- POST /iocs - Create IOC
- GET /iocs/{id} - Get IOC details
- POST /iocs/bulk - Bulk create IOCs
- POST /iocs/{id}/enrich - Enrich IOC
"""

from typing import List, Optional
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status, Query, UploadFile, File
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_

from app.core.logging import get_logger
from app.core.security import get_current_user_token, TokenPayload, PermissionChecker, Permission
from app.db.session import get_db
from app.schemas.ioc import (
    IOCCreate,
    IOCUpdate,
    IOCResponse,
    IOCDetailResponse,
    IOCListResponse,
    IOCBulkCreate,
    IOCBulkResponse,
    IOCEnrichRequest,
    IOCEnrichResponse,
    IOCType,
    IOCStatus,
    IOCConfidence,
)
from app.models.ioc import IOC

logger = get_logger(__name__)
router = APIRouter()


# ===================
# List IOCs
# ===================

@router.get(
    "",
    response_model=IOCListResponse,
    summary="List IOCs"
)
async def list_iocs(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_IOCS])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    ioc_type: Optional[IOCType] = None,
    status_filter: Optional[IOCStatus] = Query(None, alias="status"),
    confidence: Optional[IOCConfidence] = None,
    is_malicious: Optional[bool] = None,
    search: Optional[str] = None,
):
    """
    List IOC records with filtering and pagination.
    
    - **ioc_type**: Filter by IOC type (ip, domain, hash, url, email)
    - **status**: Filter by status (new, active, inactive, deprecated)
    - **confidence**: Filter by confidence level
    - **is_malicious**: Filter by malicious flag
    """
    query = select(IOC).where(IOC.is_deleted == False)
    
    # Apply filters
    if ioc_type:
        query = query.where(IOC.ioc_type == ioc_type.value)
    if status_filter:
        query = query.where(IOC.status == status_filter.value)
    if confidence:
        query = query.where(IOC.confidence == confidence.value)
    if is_malicious is not None:
        query = query.where(IOC.is_malicious == is_malicious)
    if search:
        query = query.where(IOC.value.ilike(f"%{search}%"))
    
    # Count total
    count_query = select(func.count()).select_from(query.subquery())
    total_result = await db.execute(count_query)
    total = total_result.scalar_one()
    
    # Apply pagination
    query = query.order_by(IOC.created_at.desc())
    offset = (page - 1) * page_size
    query = query.offset(offset).limit(page_size)
    
    result = await db.execute(query)
    iocs = result.scalars().all()
    
    return IOCListResponse(
        iocs=[IOCResponse.model_validate(i) for i in iocs],
        total=total,
        page=page,
        page_size=page_size,
        pages=(total + page_size - 1) // page_size
    )


# ===================
# Create IOC
# ===================

@router.post(
    "",
    response_model=IOCResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create IOC"
)
async def create_ioc(
    ioc_data: IOCCreate,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_IOCS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Create a new Indicator of Compromise.
    
    - **value**: The IOC value (IP, domain, hash, etc.)
    - **ioc_type**: Type of IOC
    - **threat_id**: Optional linked threat
    """
    # Check for duplicates
    existing = await db.execute(
        select(IOC).where(
            and_(
                IOC.value == ioc_data.value,
                IOC.ioc_type == ioc_data.ioc_type.value,
                IOC.is_deleted == False
            )
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="IOC with this value and type already exists"
        )
    
    new_ioc = IOC(
        value=ioc_data.value,
        ioc_type=ioc_data.ioc_type.value,
        threat_id=ioc_data.threat_id,
        source=ioc_data.source,
        confidence=ioc_data.confidence.value if ioc_data.confidence else "medium",
        is_malicious=ioc_data.is_malicious,
        tags=ioc_data.tags or [],
        context=ioc_data.context or {},
    )
    
    db.add(new_ioc)
    await db.commit()
    await db.refresh(new_ioc)
    
    logger.info(f"Created IOC: {new_ioc.id} - {new_ioc.value}")
    
    return new_ioc


# ===================
# Get IOC Details
# ===================

@router.get(
    "/{ioc_id}",
    response_model=IOCDetailResponse,
    summary="Get IOC details"
)
async def get_ioc(
    ioc_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_IOCS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get detailed information about a specific IOC.
    """
    result = await db.execute(
        select(IOC).where(
            and_(
                IOC.id == ioc_id,
                IOC.is_deleted == False
            )
        )
    )
    ioc = result.scalar_one_or_none()
    
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IOC not found"
        )
    
    return IOCDetailResponse.model_validate(ioc)


# ===================
# Bulk Create IOCs
# ===================

@router.post(
    "/bulk",
    response_model=IOCBulkResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Bulk create IOCs"
)
async def bulk_create_iocs(
    bulk_data: IOCBulkCreate,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_IOCS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Create multiple IOCs at once.
    
    - Returns count of created, duplicates, and errors
    """
    created = 0
    duplicates = 0
    errors = []
    
    for ioc_data in bulk_data.iocs:
        try:
            # Check for duplicates
            existing = await db.execute(
                select(IOC).where(
                    and_(
                        IOC.value == ioc_data.value,
                        IOC.ioc_type == ioc_data.ioc_type.value,
                        IOC.is_deleted == False
                    )
                )
            )
            if existing.scalar_one_or_none():
                duplicates += 1
                continue
            
            new_ioc = IOC(
                value=ioc_data.value,
                ioc_type=ioc_data.ioc_type.value,
                threat_id=ioc_data.threat_id or bulk_data.threat_id,
                source=ioc_data.source or bulk_data.source,
                confidence=ioc_data.confidence.value if ioc_data.confidence else "medium",
                tags=ioc_data.tags or bulk_data.tags,
            )
            db.add(new_ioc)
            created += 1
            
        except Exception as e:
            errors.append({"value": ioc_data.value, "error": str(e)})
    
    await db.commit()
    
    return IOCBulkResponse(
        created=created,
        duplicates=duplicates,
        errors=errors,
        total_processed=len(bulk_data.iocs)
    )


# ===================
# Enrich IOC
# ===================

@router.post(
    "/{ioc_id}/enrich",
    response_model=IOCEnrichResponse,
    summary="Enrich IOC with external data"
)
async def enrich_ioc(
    ioc_id: str,
    enrich_request: IOCEnrichRequest,
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_IOCS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Enrich IOC with data from external threat intelligence sources.
    
    Sources:
    - VirusTotal
    - AbuseIPDB
    - Shodan
    - GreyNoise
    - AlienVault OTX
    """
    result = await db.execute(
        select(IOC).where(
            and_(
                IOC.id == ioc_id,
                IOC.is_deleted == False
            )
        )
    )
    ioc = result.scalar_one_or_none()
    
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IOC not found"
        )
    
    enrichment_data = {}
    
    # Simulate enrichment (would call external APIs in production)
    if "virustotal" in enrich_request.sources:
        enrichment_data["virustotal"] = {
            "detected": True,
            "detection_ratio": "45/70",
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "categories": ["malware", "phishing"]
        }
    
    if "abuseipdb" in enrich_request.sources:
        enrichment_data["abuseipdb"] = {
            "abuse_confidence_score": 85,
            "total_reports": 127,
            "last_reported": datetime.now(timezone.utc).isoformat(),
            "country_code": "CN"
        }
    
    if "shodan" in enrich_request.sources:
        enrichment_data["shodan"] = {
            "ports": [22, 80, 443, 8080],
            "hostnames": ["example.malicious.com"],
            "os": "Linux",
            "organization": "Unknown ISP"
        }
    
    # Update IOC with enrichment data
    ioc.enrichment = enrichment_data
    ioc.last_enriched = datetime.now(timezone.utc)
    
    # Update malicious flag based on enrichment
    if enrichment_data.get("virustotal", {}).get("detected"):
        ioc.is_malicious = True
        ioc.confidence = "high"
    
    await db.commit()
    
    return IOCEnrichResponse(
        ioc_id=ioc_id,
        enrichment=enrichment_data,
        is_malicious=ioc.is_malicious,
        confidence=ioc.confidence,
        sources_queried=enrich_request.sources,
        enriched_at=datetime.now(timezone.utc)
    )


# ===================
# Delete IOC
# ===================

@router.delete(
    "/{ioc_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete IOC"
)
async def delete_ioc(
    ioc_id: str,
    token: TokenPayload = Depends(PermissionChecker([Permission.WRITE_IOCS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Soft delete an IOC.
    """
    result = await db.execute(
        select(IOC).where(
            and_(
                IOC.id == ioc_id,
                IOC.is_deleted == False
            )
        )
    )
    ioc = result.scalar_one_or_none()
    
    if not ioc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="IOC not found"
        )
    
    ioc.is_deleted = True
    await db.commit()
    
    logger.info(f"Deleted IOC: {ioc_id}")


# ===================
# IOC Statistics
# ===================

@router.get(
    "/stats/overview",
    summary="Get IOC statistics"
)
async def get_ioc_stats(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_IOCS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get aggregated IOC statistics.
    """
    # Total IOCs
    total_result = await db.execute(
        select(func.count()).where(IOC.is_deleted == False)
    )
    total = total_result.scalar_one()
    
    # By type
    type_query = select(
        IOC.ioc_type,
        func.count()
    ).where(IOC.is_deleted == False).group_by(IOC.ioc_type)
    
    type_result = await db.execute(type_query)
    by_type = {row[0]: row[1] for row in type_result}
    
    # Malicious count
    malicious_result = await db.execute(
        select(func.count()).where(
            and_(
                IOC.is_deleted == False,
                IOC.is_malicious == True
            )
        )
    )
    malicious_count = malicious_result.scalar_one()
    
    return {
        "total": total,
        "by_type": by_type,
        "malicious_count": malicious_count,
        "benign_count": total - malicious_count
    }
