"""
Threat Intelligence Tasks
=========================
Celery tasks for threat analysis and processing.
"""

import asyncio
from typing import Dict, Any, List
from datetime import datetime, timezone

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
def analyze_threat(self, threat_id: str) -> Dict[str, Any]:
    """
    Analyze a threat using AI agents.
    
    This task:
    1. Fetches threat data
    2. Runs multi-agent analysis
    3. Updates threat with AI insights
    4. Publishes real-time update
    """
    async def _analyze():
        from app.db.session import async_session_maker
        from app.models.threat import Threat
        from app.agents.crew.threat_intel_crew import ThreatIntelCrew
        from app.services.websocket_service import publish_threat_event
        from sqlalchemy import select
        
        async with async_session_maker() as db:
            # Fetch threat
            result = await db.execute(
                select(Threat).where(Threat.id == threat_id)
            )
            threat = result.scalar_one_or_none()
            
            if not threat:
                return {"error": "Threat not found"}
            
            # Run AI analysis
            crew = ThreatIntelCrew(verbose=False)
            
            threat_data = {
                "title": threat.title,
                "description": threat.description,
                "severity": threat.severity,
                "category": threat.category,
                "tags": threat.tags or [],
                "raw_data": threat.raw_data or {}
            }
            
            analysis_result = await crew.analyze_threat(
                threat_data=threat_data,
                include_vulnerabilities=True,
                include_response_plan=True
            )
            
            # Update threat
            threat.ai_analysis = analysis_result.get("analysis", {})
            threat.ai_summary = analysis_result.get("analysis", {}).get("summary", "")
            threat.status = "analyzed"
            threat.analyzed_at = datetime.now(timezone.utc)
            
            await db.commit()
            
            # Publish real-time update
            await publish_threat_event(
                "analyzed",
                {
                    "threat_id": threat_id,
                    "severity": threat.severity,
                    "analysis": analysis_result.get("analysis", {})
                }
            )
            
            return {
                "threat_id": threat_id,
                "status": "analyzed",
                "analysis": analysis_result
            }
    
    try:
        result = run_async(_analyze())
        logger.info(f"Threat analysis completed: {threat_id}")
        return result
    except Exception as e:
        logger.error(f"Threat analysis failed: {e}")
        self.retry(exc=e, countdown=60 * (self.request.retries + 1))


@shared_task(bind=True, max_retries=3)
def correlate_iocs_for_threat(self, threat_id: str) -> Dict[str, Any]:
    """
    Find and correlate IOCs for a threat.
    """
    async def _correlate():
        from app.db.session import async_session_maker
        from app.models.threat import Threat
        from app.models.ioc import IOC
        from sqlalchemy import select, and_, or_
        
        async with async_session_maker() as db:
            # Fetch threat
            result = await db.execute(
                select(Threat).where(Threat.id == threat_id)
            )
            threat = result.scalar_one_or_none()
            
            if not threat:
                return {"error": "Threat not found"}
            
            # Find related IOCs
            # 1. Directly linked
            linked_result = await db.execute(
                select(IOC).where(IOC.threat_id == threat_id)
            )
            linked_iocs = linked_result.scalars().all()
            
            # 2. Similar tags
            if threat.tags:
                tag_result = await db.execute(
                    select(IOC).where(
                        IOC.tags.op("&&")(threat.tags)  # PostgreSQL array overlap
                    ).limit(50)
                )
                tag_iocs = tag_result.scalars().all()
            else:
                tag_iocs = []
            
            correlations = {
                "direct": [{"id": str(i.id), "value": i.value, "type": i.ioc_type} for i in linked_iocs],
                "by_tags": [{"id": str(i.id), "value": i.value, "type": i.ioc_type} for i in tag_iocs],
                "total": len(linked_iocs) + len(tag_iocs)
            }
            
            # Update threat with correlation data
            threat.ioc_correlations = correlations
            await db.commit()
            
            return correlations
    
    try:
        result = run_async(_correlate())
        logger.info(f"IOC correlation completed for threat: {threat_id}")
        return result
    except Exception as e:
        logger.error(f"IOC correlation failed: {e}")
        self.retry(exc=e, countdown=60)


@shared_task
def update_risk_scores() -> Dict[str, int]:
    """
    Periodic task to update risk scores for all threats.
    """
    async def _update_scores():
        from app.db.session import async_session_maker
        from app.models.threat import Threat
        from sqlalchemy import select
        
        updated_count = 0
        
        async with async_session_maker() as db:
            result = await db.execute(
                select(Threat).where(Threat.is_deleted == False)
            )
            threats = result.scalars().all()
            
            for threat in threats:
                # Calculate new risk score based on various factors
                base_score = {
                    "critical": 9.5,
                    "high": 7.5,
                    "medium": 5.0,
                    "low": 2.5
                }.get(threat.severity, 5.0)
                
                # Adjust based on AI analysis
                if threat.ai_analysis:
                    confidence = threat.ai_analysis.get("confidence", 0.5)
                    base_score *= confidence
                
                # Adjust based on IOC count
                if threat.ioc_correlations:
                    ioc_count = threat.ioc_correlations.get("total", 0)
                    if ioc_count > 10:
                        base_score *= 1.2
                
                threat.risk_score = min(10.0, base_score)
                updated_count += 1
            
            await db.commit()
        
        return {"updated": updated_count}
    
    result = run_async(_update_scores())
    logger.info(f"Risk scores updated: {result['updated']} threats")
    return result


@shared_task(bind=True, max_retries=3)
def enrich_ioc(self, ioc_id: str, sources: List[str] = None) -> Dict[str, Any]:
    """
    Enrich an IOC with external threat intelligence.
    """
    async def _enrich():
        from app.db.session import async_session_maker
        from app.models.ioc import IOC
        from sqlalchemy import select
        import httpx
        
        sources = sources or ["virustotal", "abuseipdb"]
        
        async with async_session_maker() as db:
            result = await db.execute(
                select(IOC).where(IOC.id == ioc_id)
            )
            ioc = result.scalar_one_or_none()
            
            if not ioc:
                return {"error": "IOC not found"}
            
            enrichment = {}
            
            # VirusTotal enrichment (simulated)
            if "virustotal" in sources:
                enrichment["virustotal"] = {
                    "detected": True,
                    "detection_ratio": "45/70",
                    "categories": ["malware", "phishing"]
                }
            
            # AbuseIPDB enrichment (simulated)
            if "abuseipdb" in sources:
                enrichment["abuseipdb"] = {
                    "abuse_score": 85,
                    "total_reports": 127,
                    "country": "CN"
                }
            
            # Update IOC
            ioc.enrichment = enrichment
            ioc.last_enriched = datetime.now(timezone.utc)
            
            # Set malicious flag based on enrichment
            if enrichment.get("virustotal", {}).get("detected"):
                ioc.is_malicious = True
                ioc.confidence = "high"
            
            await db.commit()
            
            return {
                "ioc_id": ioc_id,
                "enrichment": enrichment
            }
    
    try:
        result = run_async(_enrich())
        logger.info(f"IOC enrichment completed: {ioc_id}")
        return result
    except Exception as e:
        logger.error(f"IOC enrichment failed: {e}")
        self.retry(exc=e, countdown=60)


@shared_task
def bulk_analyze_threats(threat_ids: List[str]) -> Dict[str, Any]:
    """
    Analyze multiple threats in bulk.
    """
    results = {"analyzed": 0, "failed": 0, "errors": []}
    
    for threat_id in threat_ids:
        try:
            analyze_threat.delay(threat_id)
            results["analyzed"] += 1
        except Exception as e:
            results["failed"] += 1
            results["errors"].append({"threat_id": threat_id, "error": str(e)})
    
    logger.info(f"Bulk threat analysis queued: {results['analyzed']} threats")
    return results
