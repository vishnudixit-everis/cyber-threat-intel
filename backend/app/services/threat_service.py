"""
Threat Intelligence Service
===========================
Core business logic for threat management and AI analysis.
"""

from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import asyncio
import httpx

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, and_

from app.core.config import settings
from app.core.logging import get_logger
from app.models.threat import Threat
from app.models.ioc import IOC

logger = get_logger(__name__)


class ThreatIntelService:
    """
    Service for threat intelligence operations.
    
    Handles:
    - Threat data management
    - External feed integration
    - AI-powered analysis
    - IOC correlation
    """
    
    def __init__(self, db: AsyncSession):
        self.db = db
    
    async def get_threat_by_id(self, threat_id: str) -> Optional[Threat]:
        """Get a threat by ID."""
        result = await self.db.execute(
            select(Threat).where(
                and_(
                    Threat.id == threat_id,
                    Threat.is_deleted == False
                )
            )
        )
        return result.scalar_one_or_none()
    
    async def search_threats(
        self,
        query: str,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        limit: int = 20
    ) -> List[Threat]:
        """Search threats with filters."""
        from sqlalchemy import or_
        
        stmt = select(Threat).where(Threat.is_deleted == False)
        
        if query:
            stmt = stmt.where(
                or_(
                    Threat.title.ilike(f"%{query}%"),
                    Threat.description.ilike(f"%{query}%")
                )
            )
        
        if severity:
            stmt = stmt.where(Threat.severity == severity)
        if category:
            stmt = stmt.where(Threat.category == category)
        
        stmt = stmt.order_by(Threat.created_at.desc()).limit(limit)
        
        result = await self.db.execute(stmt)
        return list(result.scalars().all())
    
    async def analyze_threat_with_ai(
        self,
        threat: Threat,
        include_mitre: bool = True,
        include_recommendations: bool = True
    ) -> Dict[str, Any]:
        """
        Perform AI-powered threat analysis.
        
        Uses multi-agent system to:
        - Assess threat severity
        - Map to MITRE ATT&CK
        - Generate recommendations
        """
        from app.agents.crew.threat_intel_crew import ThreatIntelCrew
        
        crew = ThreatIntelCrew(verbose=False)
        
        threat_data = {
            "title": threat.title,
            "description": threat.description,
            "severity": threat.severity,
            "category": threat.category,
            "tags": threat.tags or [],
            "raw_data": threat.raw_data or {}
        }
        
        try:
            result = await crew.analyze_threat(
                threat_data=threat_data,
                include_vulnerabilities=include_mitre,
                include_response_plan=include_recommendations
            )
            
            # Update threat with AI analysis
            threat.ai_analysis = result.get("analysis", {})
            threat.ai_summary = result.get("analysis", {}).get("summary", "")
            threat.status = "analyzed"
            
            await self.db.commit()
            
            return result
            
        except Exception as e:
            logger.error(f"AI analysis failed: {e}")
            raise
    
    async def correlate_iocs(self, threat_id: str) -> List[Dict[str, Any]]:
        """Find related IOCs for a threat."""
        threat = await self.get_threat_by_id(threat_id)
        if not threat:
            return []
        
        # Get IOCs linked to this threat
        result = await self.db.execute(
            select(IOC).where(
                and_(
                    IOC.threat_id == threat_id,
                    IOC.is_deleted == False
                )
            )
        )
        linked_iocs = result.scalars().all()
        
        # Find similar IOCs based on tags/context
        correlations = []
        
        for ioc in linked_iocs:
            correlations.append({
                "ioc_id": str(ioc.id),
                "value": ioc.value,
                "type": ioc.ioc_type,
                "confidence": ioc.confidence,
                "is_malicious": ioc.is_malicious
            })
        
        return correlations


class ThreatFeedService:
    """
    Service for external threat feed integration.
    
    Supports:
    - AlienVault OTX
    - Abuse.ch
    - MISP
    - Custom feeds
    """
    
    def __init__(self):
        self.feeds = {
            "alienvault_otx": {
                "url": "https://otx.alienvault.com/api/v1",
                "api_key": settings.ALIENVAULT_API_KEY
            },
            "abuse_ch": {
                "url": "https://urlhaus-api.abuse.ch/v1"
            }
        }
    
    async def fetch_otx_pulses(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Fetch latest pulses from AlienVault OTX."""
        if not settings.ALIENVAULT_API_KEY:
            logger.warning("AlienVault API key not configured")
            return []
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{self.feeds['alienvault_otx']['url']}/pulses/subscribed",
                    headers={"X-OTX-API-KEY": settings.ALIENVAULT_API_KEY},
                    params={"limit": limit}
                )
                response.raise_for_status()
                data = response.json()
                return data.get("results", [])
                
        except Exception as e:
            logger.error(f"Failed to fetch OTX pulses: {e}")
            return []
    
    async def fetch_urlhaus_recent(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Fetch recent URLs from URLhaus."""
        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    f"{self.feeds['abuse_ch']['url']}/urls/recent/",
                    params={"limit": limit}
                )
                response.raise_for_status()
                data = response.json()
                return data.get("urls", [])
                
        except Exception as e:
            logger.error(f"Failed to fetch URLhaus data: {e}")
            return []
    
    async def sync_feed(
        self,
        feed_name: str,
        db: AsyncSession
    ) -> Dict[str, int]:
        """
        Sync data from an external feed.
        
        Returns counts of created, updated, and skipped records.
        """
        stats = {"created": 0, "updated": 0, "skipped": 0}
        
        if feed_name == "alienvault_otx":
            pulses = await self.fetch_otx_pulses(limit=50)
            
            for pulse in pulses:
                # Create threat from pulse
                existing = await db.execute(
                    select(Threat).where(
                        Threat.source_id == pulse.get("id")
                    )
                )
                
                if existing.scalar_one_or_none():
                    stats["skipped"] += 1
                    continue
                
                threat = Threat(
                    title=pulse.get("name", "Unknown Pulse"),
                    description=pulse.get("description", ""),
                    severity="high" if "targeted" in pulse.get("tags", []) else "medium",
                    category="threat_actor" if "APT" in pulse.get("name", "") else "malware",
                    source_name="AlienVault OTX",
                    source_id=pulse.get("id"),
                    source_url=f"https://otx.alienvault.com/pulse/{pulse.get('id')}",
                    tags=pulse.get("tags", []),
                    raw_data=pulse
                )
                db.add(threat)
                stats["created"] += 1
                
                # Extract IOCs from pulse
                for indicator in pulse.get("indicators", []):
                    ioc = IOC(
                        value=indicator.get("indicator"),
                        ioc_type=self._map_indicator_type(indicator.get("type")),
                        threat_id=threat.id,
                        source="AlienVault OTX",
                        context=indicator
                    )
                    db.add(ioc)
            
            await db.commit()
        
        return stats
    
    def _map_indicator_type(self, otx_type: str) -> str:
        """Map OTX indicator types to internal types."""
        mapping = {
            "IPv4": "ip",
            "IPv6": "ip",
            "domain": "domain",
            "hostname": "domain",
            "URL": "url",
            "FileHash-MD5": "hash_md5",
            "FileHash-SHA1": "hash_sha1",
            "FileHash-SHA256": "hash_sha256",
            "email": "email"
        }
        return mapping.get(otx_type, "other")


class MITREService:
    """
    Service for MITRE ATT&CK framework integration.
    """
    
    MITRE_BASE_URL = "https://raw.githubusercontent.com/mitre/cti/master"
    
    def __init__(self):
        self._techniques_cache = {}
        self._tactics_cache = {}
    
    async def get_technique_info(self, technique_id: str) -> Optional[Dict[str, Any]]:
        """Get information about a MITRE ATT&CK technique."""
        # Would fetch from MITRE ATT&CK STIX data
        # For now, return mock data
        techniques = {
            "T1566": {
                "id": "T1566",
                "name": "Phishing",
                "description": "Adversaries may send phishing messages to gain access.",
                "tactics": ["initial-access"],
                "mitigations": ["M1017", "M1032", "M1054"]
            },
            "T1059": {
                "id": "T1059",
                "name": "Command and Scripting Interpreter",
                "description": "Adversaries may abuse command and script interpreters.",
                "tactics": ["execution"],
                "mitigations": ["M1038", "M1040", "M1042"]
            }
        }
        
        return techniques.get(technique_id.upper())
    
    async def map_threat_to_mitre(
        self,
        threat_description: str
    ) -> List[Dict[str, Any]]:
        """
        Map a threat description to MITRE ATT&CK techniques.
        
        Uses keyword matching and AI for mapping.
        """
        # Keyword-based mapping
        mappings = []
        keywords = threat_description.lower()
        
        if any(word in keywords for word in ["phishing", "email", "spear"]):
            mappings.append({
                "technique_id": "T1566",
                "confidence": 0.8,
                "context": "Email-based attack vector detected"
            })
        
        if any(word in keywords for word in ["powershell", "script", "command"]):
            mappings.append({
                "technique_id": "T1059",
                "confidence": 0.7,
                "context": "Scripting/command execution detected"
            })
        
        if any(word in keywords for word in ["credential", "password", "dump"]):
            mappings.append({
                "technique_id": "T1003",
                "confidence": 0.85,
                "context": "Credential dumping activity"
            })
        
        return mappings
