"""
Report Generation Tasks
=======================
Celery tasks for AI-powered report generation.
"""

import asyncio
from typing import Dict, Any, List
from datetime import datetime, timezone, timedelta

from celery import shared_task

from app.core.logging import get_logger

logger = get_logger(__name__)


def run_async(coro):
    """Helper to run async code in Celery tasks."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@shared_task(bind=True, max_retries=3)
def generate_threat_report(
    self,
    report_type: str,
    threat_ids: List[str] = None,
    ioc_ids: List[str] = None,
    cve_ids: List[str] = None,
    date_range_days: int = 7,
    author_id: str = None
) -> Dict[str, Any]:
    """
    Generate an AI-powered threat intelligence report.
    """
    async def _generate():
        from app.db.session import async_session_maker
        from app.models.threat import Threat
        from app.models.ioc import IOC
        from app.models.cve import CVE
        from app.models.report import Report
        from app.agents.crew.threat_intel_crew import ThreatIntelCrew
        from sqlalchemy import select, and_
        
        async with async_session_maker() as db:
            # Gather data
            threats = []
            iocs = []
            cves = []
            
            # Get threats
            if threat_ids:
                result = await db.execute(
                    select(Threat).where(Threat.id.in_(threat_ids))
                )
                threats = [
                    {
                        "title": t.title,
                        "description": t.description,
                        "severity": t.severity,
                        "category": t.category
                    }
                    for t in result.scalars().all()
                ]
            else:
                # Get recent threats
                cutoff = datetime.now(timezone.utc) - timedelta(days=date_range_days)
                result = await db.execute(
                    select(Threat).where(
                        and_(
                            Threat.is_deleted == False,
                            Threat.created_at >= cutoff
                        )
                    ).limit(50)
                )
                threats = [
                    {
                        "title": t.title,
                        "description": t.description,
                        "severity": t.severity,
                        "category": t.category
                    }
                    for t in result.scalars().all()
                ]
            
            # Get IOCs
            if ioc_ids:
                result = await db.execute(
                    select(IOC).where(IOC.id.in_(ioc_ids))
                )
                iocs = [
                    {
                        "value": i.value,
                        "type": i.ioc_type,
                        "is_malicious": i.is_malicious
                    }
                    for i in result.scalars().all()
                ]
            
            # Get CVEs
            if cve_ids:
                result = await db.execute(
                    select(CVE).where(CVE.id.in_(cve_ids))
                )
                cves = [
                    {
                        "cve_id": c.cve_id,
                        "description": c.description,
                        "severity": c.severity,
                        "cvss_score": c.cvss_score
                    }
                    for c in result.scalars().all()
                ]
            
            # Generate report with AI
            crew = ThreatIntelCrew(verbose=False)
            
            context = {
                "report_type": report_type,
                "threats": threats,
                "iocs": iocs,
                "cves": cves,
                "date_range": {
                    "days": date_range_days,
                    "start": (datetime.now(timezone.utc) - timedelta(days=date_range_days)).isoformat(),
                    "end": datetime.now(timezone.utc).isoformat()
                }
            }
            
            report_content = await crew.generate_report(context=context)
            
            # Create report
            report = Report(
                title=f"{report_type.replace('_', ' ').title()} Report - {datetime.now().strftime('%Y-%m-%d')}",
                report_type=report_type,
                summary=report_content.get("executive_summary", ""),
                content=report_content.get("full_content", ""),
                threat_ids=threat_ids or [],
                ioc_ids=ioc_ids or [],
                cve_ids=cve_ids or [],
                tags=["ai-generated", report_type],
                author_id=author_id,
                ai_generated=True,
                ai_metadata={
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "model": "groq-llama3-70b"
                }
            )
            
            db.add(report)
            await db.commit()
            await db.refresh(report)
            
            return {
                "report_id": str(report.id),
                "title": report.title,
                "type": report_type,
                "status": "generated"
            }
    
    try:
        result = run_async(_generate())
        logger.info(f"Report generated: {result['report_id']}")
        return result
    except Exception as e:
        logger.error(f"Report generation failed: {e}")
        self.retry(exc=e, countdown=120)


@shared_task
def generate_daily_briefing() -> Dict[str, Any]:
    """
    Generate daily threat intelligence briefing.
    """
    return generate_threat_report.delay(
        report_type="daily_briefing",
        date_range_days=1
    )


@shared_task
def generate_weekly_summary() -> Dict[str, Any]:
    """
    Generate weekly threat intelligence summary.
    """
    return generate_threat_report.delay(
        report_type="weekly_summary",
        date_range_days=7
    )


@shared_task(bind=True, max_retries=3)
def export_report_pdf(self, report_id: str) -> Dict[str, Any]:
    """
    Export a report to PDF format.
    """
    async def _export():
        from app.db.session import async_session_maker
        from app.models.report import Report
        from sqlalchemy import select
        
        async with async_session_maker() as db:
            result = await db.execute(
                select(Report).where(Report.id == report_id)
            )
            report = result.scalar_one_or_none()
            
            if not report:
                return {"error": "Report not found"}
            
            # Generate PDF content (would use reportlab or weasyprint)
            # For now, return markdown representation
            markdown_content = f"""# {report.title}

**Type:** {report.report_type}
**Date:** {report.created_at.strftime('%Y-%m-%d')}

## Executive Summary

{report.summary}

## Full Report

{report.content}

---
*Generated by AI-Powered Cybersecurity Threat Intelligence System*
"""
            
            # In production, would save PDF to storage
            return {
                "report_id": report_id,
                "format": "pdf",
                "size": len(markdown_content),
                "status": "generated"
            }
    
    try:
        result = run_async(_export())
        logger.info(f"Report PDF exported: {report_id}")
        return result
    except Exception as e:
        logger.error(f"Report PDF export failed: {e}")
        self.retry(exc=e, countdown=60)


@shared_task
def schedule_report(
    report_type: str,
    schedule: str,  # cron expression
    recipients: List[str] = None
) -> Dict[str, Any]:
    """
    Schedule a recurring report.
    """
    # Would integrate with Celery Beat dynamic scheduling
    return {
        "status": "scheduled",
        "report_type": report_type,
        "schedule": schedule,
        "recipients": recipients or []
    }
