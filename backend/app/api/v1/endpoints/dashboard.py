"""
Dashboard API Endpoints
=======================
Endpoints for dashboard data, metrics, and real-time updates.

Endpoints:
- GET /dashboard/overview - Overview statistics
- GET /dashboard/trends - Threat trends
- GET /dashboard/alerts - Active alerts
- WebSocket /dashboard/live - Real-time updates
"""

from typing import List, Optional, Dict, Any
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, status, Query, WebSocket, WebSocketDisconnect
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_, or_, text
from pydantic import BaseModel, Field

from app.core.logging import get_logger
from app.core.security import get_current_user_token, TokenPayload, PermissionChecker, Permission
from app.db.session import get_db
from app.models.threat import Threat
from app.models.ioc import IOC
from app.models.cve import CVE
from app.models.incident import Incident

logger = get_logger(__name__)
router = APIRouter()


# ===================
# Pydantic Models
# ===================

class DashboardOverview(BaseModel):
    total_threats: int
    total_iocs: int
    total_cves: int
    active_incidents: int
    threats_by_severity: Dict[str, int]
    iocs_by_type: Dict[str, int]
    cves_by_severity: Dict[str, int]
    recent_activity: List[Dict[str, Any]]


class ThreatTrend(BaseModel):
    date: str
    count: int
    severity_breakdown: Dict[str, int]


class ThreatTrendsResponse(BaseModel):
    period: str
    trends: List[ThreatTrend]
    summary: Dict[str, Any]


class Alert(BaseModel):
    id: str
    type: str
    severity: str
    title: str
    description: str
    timestamp: datetime
    source: Optional[str] = None
    is_read: bool = False


class AlertsResponse(BaseModel):
    alerts: List[Alert]
    total: int
    unread_count: int


class MetricCard(BaseModel):
    title: str
    value: Any
    change: Optional[float] = None
    change_period: Optional[str] = None
    trend: Optional[str] = None


# ===================
# Dashboard Overview
# ===================

@router.get(
    "/overview",
    response_model=DashboardOverview,
    summary="Dashboard overview"
)
async def get_dashboard_overview(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get comprehensive dashboard overview with key metrics.
    
    Returns:
    - Total counts for threats, IOCs, CVEs
    - Active incident count
    - Breakdowns by severity/type
    - Recent activity feed
    """
    # Total threats
    threat_count = await db.execute(
        select(func.count()).where(Threat.is_deleted == False)
    )
    total_threats = threat_count.scalar_one()
    
    # Total IOCs
    ioc_count = await db.execute(
        select(func.count()).where(IOC.is_deleted == False)
    )
    total_iocs = ioc_count.scalar_one()
    
    # Total CVEs
    cve_count = await db.execute(
        select(func.count()).where(CVE.is_deleted == False)
    )
    total_cves = cve_count.scalar_one()
    
    # Active incidents
    incident_count = await db.execute(
        select(func.count()).where(
            and_(
                Incident.is_deleted == False,
                Incident.status.in_(["new", "investigating", "containment"])
            )
        )
    )
    active_incidents = incident_count.scalar_one()
    
    # Threats by severity
    severity_query = select(
        Threat.severity,
        func.count()
    ).where(Threat.is_deleted == False).group_by(Threat.severity)
    
    severity_result = await db.execute(severity_query)
    threats_by_severity = {row[0] or "unknown": row[1] for row in severity_result}
    
    # IOCs by type
    ioc_type_query = select(
        IOC.ioc_type,
        func.count()
    ).where(IOC.is_deleted == False).group_by(IOC.ioc_type)
    
    ioc_type_result = await db.execute(ioc_type_query)
    iocs_by_type = {row[0] or "unknown": row[1] for row in ioc_type_result}
    
    # CVEs by severity
    cve_severity_query = select(
        CVE.severity,
        func.count()
    ).where(CVE.is_deleted == False).group_by(CVE.severity)
    
    cve_severity_result = await db.execute(cve_severity_query)
    cves_by_severity = {row[0] or "unknown": row[1] for row in cve_severity_result}
    
    # Recent activity (last 10 items)
    recent_threats = await db.execute(
        select(Threat).where(Threat.is_deleted == False)
        .order_by(Threat.created_at.desc())
        .limit(5)
    )
    
    recent_activity = []
    for t in recent_threats.scalars().all():
        recent_activity.append({
            "type": "threat",
            "id": str(t.id),
            "title": t.title,
            "severity": t.severity,
            "timestamp": t.created_at.isoformat()
        })
    
    recent_iocs = await db.execute(
        select(IOC).where(IOC.is_deleted == False)
        .order_by(IOC.created_at.desc())
        .limit(5)
    )
    
    for i in recent_iocs.scalars().all():
        recent_activity.append({
            "type": "ioc",
            "id": str(i.id),
            "title": f"{i.ioc_type}: {i.value[:30]}...",
            "severity": "medium" if i.is_malicious else "low",
            "timestamp": i.created_at.isoformat()
        })
    
    # Sort by timestamp
    recent_activity.sort(key=lambda x: x["timestamp"], reverse=True)
    recent_activity = recent_activity[:10]
    
    return DashboardOverview(
        total_threats=total_threats,
        total_iocs=total_iocs,
        total_cves=total_cves,
        active_incidents=active_incidents,
        threats_by_severity=threats_by_severity,
        iocs_by_type=iocs_by_type,
        cves_by_severity=cves_by_severity,
        recent_activity=recent_activity
    )


# ===================
# Threat Trends
# ===================

@router.get(
    "/trends",
    response_model=ThreatTrendsResponse,
    summary="Threat trends"
)
async def get_threat_trends(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
    period: str = Query("7d", regex="^(24h|7d|30d|90d)$"),
):
    """
    Get threat trends over time.
    
    Periods:
    - 24h: Last 24 hours (hourly breakdown)
    - 7d: Last 7 days (daily breakdown)
    - 30d: Last 30 days (daily breakdown)
    - 90d: Last 90 days (weekly breakdown)
    """
    now = datetime.now(timezone.utc)
    
    if period == "24h":
        start_date = now - timedelta(hours=24)
        interval = "hour"
    elif period == "7d":
        start_date = now - timedelta(days=7)
        interval = "day"
    elif period == "30d":
        start_date = now - timedelta(days=30)
        interval = "day"
    else:  # 90d
        start_date = now - timedelta(days=90)
        interval = "week"
    
    # Get threats in period
    threats_result = await db.execute(
        select(Threat).where(
            and_(
                Threat.is_deleted == False,
                Threat.created_at >= start_date
            )
        )
    )
    threats = threats_result.scalars().all()
    
    # Group by interval
    trends = []
    if interval == "hour":
        for i in range(24):
            hour_start = now - timedelta(hours=24-i)
            hour_end = now - timedelta(hours=23-i)
            
            hour_threats = [
                t for t in threats 
                if hour_start <= t.created_at < hour_end
            ]
            
            severity_breakdown = {}
            for t in hour_threats:
                sev = t.severity or "unknown"
                severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1
            
            trends.append(ThreatTrend(
                date=hour_start.strftime("%H:00"),
                count=len(hour_threats),
                severity_breakdown=severity_breakdown
            ))
    
    elif interval == "day":
        days = 7 if period == "7d" else 30
        for i in range(days):
            day_start = (now - timedelta(days=days-i)).replace(hour=0, minute=0, second=0)
            day_end = day_start + timedelta(days=1)
            
            day_threats = [
                t for t in threats 
                if day_start <= t.created_at < day_end
            ]
            
            severity_breakdown = {}
            for t in day_threats:
                sev = t.severity or "unknown"
                severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1
            
            trends.append(ThreatTrend(
                date=day_start.strftime("%Y-%m-%d"),
                count=len(day_threats),
                severity_breakdown=severity_breakdown
            ))
    
    else:  # week
        for i in range(13):  # ~90 days = 13 weeks
            week_start = now - timedelta(weeks=13-i)
            week_end = week_start + timedelta(weeks=1)
            
            week_threats = [
                t for t in threats 
                if week_start <= t.created_at < week_end
            ]
            
            severity_breakdown = {}
            for t in week_threats:
                sev = t.severity or "unknown"
                severity_breakdown[sev] = severity_breakdown.get(sev, 0) + 1
            
            trends.append(ThreatTrend(
                date=f"Week {i+1}",
                count=len(week_threats),
                severity_breakdown=severity_breakdown
            ))
    
    # Calculate summary
    total = len(threats)
    critical = len([t for t in threats if t.severity == "critical"])
    high = len([t for t in threats if t.severity == "high"])
    
    return ThreatTrendsResponse(
        period=period,
        trends=trends,
        summary={
            "total_threats": total,
            "critical_count": critical,
            "high_count": high,
            "avg_per_day": round(total / (30 if period == "30d" else 7 if period == "7d" else 1), 2)
        }
    )


# ===================
# Active Alerts
# ===================

@router.get(
    "/alerts",
    response_model=AlertsResponse,
    summary="Get active alerts"
)
async def get_alerts(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    unread_only: bool = False,
):
    """
    Get active security alerts.
    
    Alerts are generated from:
    - New critical/high severity threats
    - Confirmed malicious IOCs
    - High-CVSS vulnerabilities
    - New incidents
    """
    now = datetime.now(timezone.utc)
    alerts = []
    
    # Critical threats in last 24h
    critical_threats = await db.execute(
        select(Threat).where(
            and_(
                Threat.is_deleted == False,
                Threat.severity == "critical",
                Threat.created_at >= now - timedelta(hours=24)
            )
        ).order_by(Threat.created_at.desc()).limit(10)
    )
    
    for t in critical_threats.scalars().all():
        alerts.append(Alert(
            id=str(t.id),
            type="threat",
            severity="critical",
            title=f"Critical Threat: {t.title}",
            description=t.description[:200] if t.description else "",
            timestamp=t.created_at,
            source=t.source_name
        ))
    
    # Malicious IOCs
    malicious_iocs = await db.execute(
        select(IOC).where(
            and_(
                IOC.is_deleted == False,
                IOC.is_malicious == True,
                IOC.created_at >= now - timedelta(hours=24)
            )
        ).order_by(IOC.created_at.desc()).limit(10)
    )
    
    for i in malicious_iocs.scalars().all():
        alerts.append(Alert(
            id=str(i.id),
            type="ioc",
            severity="high",
            title=f"Malicious IOC: {i.ioc_type}",
            description=f"Value: {i.value}",
            timestamp=i.created_at,
            source=i.source
        ))
    
    # Critical CVEs
    critical_cves = await db.execute(
        select(CVE).where(
            and_(
                CVE.is_deleted == False,
                CVE.severity == "critical",
                CVE.has_exploit == True
            )
        ).order_by(CVE.created_at.desc()).limit(5)
    )
    
    for c in critical_cves.scalars().all():
        alerts.append(Alert(
            id=str(c.id),
            type="cve",
            severity="critical",
            title=f"Exploitable CVE: {c.cve_id}",
            description=c.title or c.description[:100] if c.description else "",
            timestamp=c.created_at
        ))
    
    # Sort all alerts by timestamp
    alerts.sort(key=lambda x: x.timestamp, reverse=True)
    
    # Apply severity filter
    if severity:
        alerts = [a for a in alerts if a.severity == severity]
    
    total = len(alerts)
    unread_count = len([a for a in alerts if not a.is_read])
    
    # Pagination
    start = (page - 1) * page_size
    end = start + page_size
    alerts = alerts[start:end]
    
    return AlertsResponse(
        alerts=alerts,
        total=total,
        unread_count=unread_count
    )


# ===================
# Metric Cards
# ===================

@router.get(
    "/metrics",
    summary="Get dashboard metric cards"
)
async def get_metric_cards(
    token: TokenPayload = Depends(PermissionChecker([Permission.READ_THREATS])),
    db: AsyncSession = Depends(get_db),
):
    """
    Get metric cards for dashboard display.
    """
    now = datetime.now(timezone.utc)
    yesterday = now - timedelta(days=1)
    last_week = now - timedelta(days=7)
    
    # Threats today vs yesterday
    threats_today = await db.execute(
        select(func.count()).where(
            and_(
                Threat.is_deleted == False,
                Threat.created_at >= now.replace(hour=0, minute=0, second=0)
            )
        )
    )
    threats_yesterday = await db.execute(
        select(func.count()).where(
            and_(
                Threat.is_deleted == False,
                Threat.created_at >= yesterday.replace(hour=0, minute=0, second=0),
                Threat.created_at < now.replace(hour=0, minute=0, second=0)
            )
        )
    )
    
    today_count = threats_today.scalar_one()
    yesterday_count = threats_yesterday.scalar_one()
    
    change = ((today_count - yesterday_count) / max(yesterday_count, 1)) * 100
    
    # Active incidents
    active_incidents = await db.execute(
        select(func.count()).where(
            and_(
                Incident.is_deleted == False,
                Incident.status.in_(["new", "investigating"])
            )
        )
    )
    
    # IOCs this week
    iocs_week = await db.execute(
        select(func.count()).where(
            and_(
                IOC.is_deleted == False,
                IOC.created_at >= last_week
            )
        )
    )
    
    # Mean time to detect (placeholder)
    mttd = 4.2  # hours
    
    return {
        "metrics": [
            MetricCard(
                title="Threats Today",
                value=today_count,
                change=round(change, 1),
                change_period="vs yesterday",
                trend="up" if change > 0 else "down"
            ),
            MetricCard(
                title="Active Incidents",
                value=active_incidents.scalar_one(),
                trend="neutral"
            ),
            MetricCard(
                title="IOCs This Week",
                value=iocs_week.scalar_one(),
                change_period="7 days"
            ),
            MetricCard(
                title="Mean Time to Detect",
                value=f"{mttd}h",
                change=-12.5,
                change_period="vs last week",
                trend="down"
            )
        ]
    }


# ===================
# Live Updates WebSocket
# ===================

class DashboardConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    
    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)
    
    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
    
    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                pass


dashboard_manager = DashboardConnectionManager()


@router.websocket("/live")
async def websocket_live_updates(websocket: WebSocket):
    """
    WebSocket endpoint for real-time dashboard updates.
    
    Sends periodic updates:
    - New threats
    - IOC detections
    - Incident updates
    - Metric refreshes
    """
    await dashboard_manager.connect(websocket)
    
    try:
        while True:
            # Wait for client messages or send periodic updates
            try:
                data = await asyncio.wait_for(
                    websocket.receive_json(),
                    timeout=30.0  # Send update every 30 seconds
                )
                
                if data.get("type") == "ping":
                    await websocket.send_json({"type": "pong"})
                    
            except asyncio.TimeoutError:
                # Send periodic update
                await websocket.send_json({
                    "type": "update",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "data": {
                        "message": "Dashboard heartbeat"
                    }
                })
                
    except WebSocketDisconnect:
        dashboard_manager.disconnect(websocket)


import asyncio
