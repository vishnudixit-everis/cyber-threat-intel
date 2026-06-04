"""
Feed Sync Tasks
===============
Celery tasks for syncing external threat intelligence feeds.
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
def sync_alienvault_otx(self) -> Dict[str, Any]:
    """
    Sync threat data from AlienVault OTX.
    """
    async def _sync():
        from app.db.session import async_session_maker
        from app.services.threat_service import ThreatFeedService
        
        async with async_session_maker() as db:
            feed_service = ThreatFeedService()
            stats = await feed_service.sync_feed("alienvault_otx", db)
            
            return {
                "source": "alienvault_otx",
                "stats": stats,
                "synced_at": datetime.now(timezone.utc).isoformat()
            }
    
    try:
        result = run_async(_sync())
        logger.info(f"AlienVault OTX sync completed: {result['stats']}")
        return result
    except Exception as e:
        logger.error(f"AlienVault OTX sync failed: {e}")
        self.retry(exc=e, countdown=300)


@shared_task(bind=True, max_retries=3)
def sync_abuse_ch(self) -> Dict[str, Any]:
    """
    Sync data from Abuse.ch feeds (URLhaus, Feodo Tracker, etc.)
    """
    async def _sync():
        from app.db.session import async_session_maker
        from app.services.threat_service import ThreatFeedService
        from app.models.ioc import IOC
        
        async with async_session_maker() as db:
            feed_service = ThreatFeedService()
            
            # Fetch URLhaus data
            urls = await feed_service.fetch_urlhaus_recent(limit=100)
            
            stats = {"created": 0, "skipped": 0}
            
            for url_data in urls:
                from sqlalchemy import select
                
                # Check for existing
                existing = await db.execute(
                    select(IOC).where(IOC.value == url_data.get("url"))
                )
                
                if existing.scalar_one_or_none():
                    stats["skipped"] += 1
                    continue
                
                # Create IOC
                ioc = IOC(
                    value=url_data.get("url"),
                    ioc_type="url",
                    source="URLhaus",
                    is_malicious=True,
                    confidence="high",
                    tags=["urlhaus", url_data.get("threat", "malware")],
                    context={
                        "threat": url_data.get("threat"),
                        "date_added": url_data.get("date_added"),
                        "host": url_data.get("host")
                    }
                )
                db.add(ioc)
                stats["created"] += 1
            
            await db.commit()
            
            return {
                "source": "abuse_ch",
                "stats": stats,
                "synced_at": datetime.now(timezone.utc).isoformat()
            }
    
    try:
        result = run_async(_sync())
        logger.info(f"Abuse.ch sync completed: {result['stats']}")
        return result
    except Exception as e:
        logger.error(f"Abuse.ch sync failed: {e}")
        self.retry(exc=e, countdown=300)


@shared_task(bind=True, max_retries=3)
def sync_nvd_cves(self, days_back: int = 7) -> Dict[str, Any]:
    """
    Sync CVEs from NVD (National Vulnerability Database).
    """
    async def _sync():
        from app.db.session import async_session_maker
        from app.models.cve import CVE
        from app.core.config import settings
        from sqlalchemy import select
        import httpx
        
        async with async_session_maker() as db:
            stats = {"created": 0, "updated": 0, "skipped": 0}
            
            # Calculate date range
            end_date = datetime.now(timezone.utc)
            start_date = end_date - timedelta(days=days_back)
            
            # NVD API endpoint
            nvd_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
            
            try:
                async with httpx.AsyncClient() as client:
                    response = await client.get(
                        nvd_url,
                        params={
                            "pubStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
                            "pubEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
                            "resultsPerPage": 100
                        },
                        headers={"apiKey": settings.NVD_API_KEY} if settings.NVD_API_KEY else {},
                        timeout=60
                    )
                    
                    if response.status_code != 200:
                        return {"error": f"NVD API error: {response.status_code}"}
                    
                    data = response.json()
                    vulnerabilities = data.get("vulnerabilities", [])
                    
                    for vuln in vulnerabilities:
                        cve_data = vuln.get("cve", {})
                        cve_id = cve_data.get("id")
                        
                        if not cve_id:
                            continue
                        
                        # Check for existing
                        existing = await db.execute(
                            select(CVE).where(CVE.cve_id == cve_id)
                        )
                        existing_cve = existing.scalar_one_or_none()
                        
                        # Extract CVSS data
                        cvss_data = {}
                        metrics = cve_data.get("metrics", {})
                        
                        if "cvssMetricV31" in metrics:
                            cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
                        elif "cvssMetricV30" in metrics:
                            cvss_data = metrics["cvssMetricV30"][0]["cvssData"]
                        elif "cvssMetricV2" in metrics:
                            cvss_data = metrics["cvssMetricV2"][0]["cvssData"]
                        
                        cvss_score = cvss_data.get("baseScore")
                        severity = cvss_data.get("baseSeverity", "").lower()
                        
                        # Get description
                        descriptions = cve_data.get("descriptions", [])
                        description = next(
                            (d["value"] for d in descriptions if d["lang"] == "en"),
                            ""
                        )
                        
                        # Get CWE IDs
                        weaknesses = cve_data.get("weaknesses", [])
                        cwe_ids = []
                        for weakness in weaknesses:
                            for desc in weakness.get("description", []):
                                if desc["value"].startswith("CWE-"):
                                    cwe_ids.append(desc["value"])
                        
                        if existing_cve:
                            # Update existing
                            existing_cve.cvss_score = cvss_score
                            existing_cve.severity = severity
                            existing_cve.description = description
                            existing_cve.cwe_ids = cwe_ids
                            stats["updated"] += 1
                        else:
                            # Create new
                            new_cve = CVE(
                                cve_id=cve_id,
                                title=cve_id,
                                description=description,
                                severity=severity or "medium",
                                cvss_score=cvss_score,
                                cwe_ids=cwe_ids,
                                published_date=datetime.fromisoformat(
                                    cve_data.get("published", "").replace("Z", "+00:00")
                                ) if cve_data.get("published") else None,
                                raw_data=cve_data
                            )
                            db.add(new_cve)
                            stats["created"] += 1
                    
                    await db.commit()
                    
            except httpx.HTTPError as e:
                return {"error": f"HTTP error: {str(e)}"}
            
            return {
                "source": "nvd",
                "stats": stats,
                "date_range": {
                    "start": start_date.isoformat(),
                    "end": end_date.isoformat()
                },
                "synced_at": datetime.now(timezone.utc).isoformat()
            }
    
    try:
        result = run_async(_sync())
        logger.info(f"NVD sync completed: {result.get('stats', {})}")
        return result
    except Exception as e:
        logger.error(f"NVD sync failed: {e}")
        self.retry(exc=e, countdown=600)


@shared_task
def sync_all_feeds() -> Dict[str, Any]:
    """
    Sync all configured threat intelligence feeds.
    """
    results = {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "feeds": []
    }
    
    # Queue individual feed syncs
    try:
        sync_alienvault_otx.delay()
        results["feeds"].append({"name": "alienvault_otx", "status": "queued"})
    except Exception as e:
        results["feeds"].append({"name": "alienvault_otx", "status": "failed", "error": str(e)})
    
    try:
        sync_abuse_ch.delay()
        results["feeds"].append({"name": "abuse_ch", "status": "queued"})
    except Exception as e:
        results["feeds"].append({"name": "abuse_ch", "status": "failed", "error": str(e)})
    
    logger.info(f"All feeds sync initiated: {len(results['feeds'])} feeds")
    
    return results


@shared_task(bind=True, max_retries=3)
def sync_kev_list(self) -> Dict[str, Any]:
    """
    Sync CISA Known Exploited Vulnerabilities (KEV) catalog.
    """
    async def _sync():
        from app.db.session import async_session_maker
        from app.models.cve import CVE
        from sqlalchemy import select
        import httpx
        
        KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        
        async with async_session_maker() as db:
            stats = {"updated": 0}
            
            try:
                async with httpx.AsyncClient() as client:
                    response = await client.get(KEV_URL, timeout=30)
                    response.raise_for_status()
                    data = response.json()
                    
                    vulnerabilities = data.get("vulnerabilities", [])
                    
                    for vuln in vulnerabilities:
                        cve_id = vuln.get("cveID")
                        
                        # Find CVE and mark as in KEV
                        result = await db.execute(
                            select(CVE).where(CVE.cve_id == cve_id)
                        )
                        cve = result.scalar_one_or_none()
                        
                        if cve:
                            cve.in_kev = True
                            cve.has_exploit = True
                            cve.kev_data = vuln
                            stats["updated"] += 1
                    
                    await db.commit()
                    
            except httpx.HTTPError as e:
                return {"error": f"HTTP error: {str(e)}"}
            
            return {
                "source": "cisa_kev",
                "stats": stats,
                "synced_at": datetime.now(timezone.utc).isoformat()
            }
    
    try:
        result = run_async(_sync())
        logger.info(f"KEV sync completed: {result.get('stats', {})}")
        return result
    except Exception as e:
        logger.error(f"KEV sync failed: {e}")
        self.retry(exc=e, countdown=300)
