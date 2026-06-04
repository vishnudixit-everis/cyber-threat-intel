"""
Threat Intelligence Crew
========================
CrewAI multi-agent orchestrator for comprehensive threat analysis.

Purpose:
- Orchestrate multiple AI agents for complex analysis
- Coordinate threat intelligence workflows
- Enable agent collaboration and delegation
- Produce comprehensive intelligence products

Architecture:
- Uses CrewAI for agent orchestration
- Agents can delegate tasks to each other
- Sequential and hierarchical task execution
- Structured output compilation
"""

import json
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from crewai import Agent, Crew, Task, Process
from langchain_groq import ChatGroq

from app.core.config import get_settings
from app.core.logging import get_logger
from app.agents.threat_intel_agent import (
    create_threat_intel_agent,
    create_threat_analysis_task,
    ThreatSearchTool,
    IOCExtractorTool,
    MITREMappingTool,
)
from app.agents.vulnerability_agent import (
    create_vulnerability_agent,
    create_cve_analysis_task,
    CVELookupTool,
    EPSSLookupTool,
    KEVCheckTool,
)
from app.agents.incident_response_agent import (
    create_incident_response_agent,
    create_incident_response_task,
    PlaybookSearchTool,
    ContainmentOptionsTool,
)

settings = get_settings()
logger = get_logger(__name__)


# ===================
# Crew Configurations
# ===================

class ThreatIntelCrew:
    """
    Multi-agent crew for comprehensive threat intelligence analysis.
    
    Orchestrates:
    - Threat Intelligence Agent
    - Vulnerability Analysis Agent
    - Incident Response Agent
    
    Produces:
    - Comprehensive threat assessments
    - Prioritized vulnerability reports
    - Incident response recommendations
    """
    
    def __init__(self, verbose: bool = False):
        """
        Initialize the threat intelligence crew.
        
        Args:
            verbose: Enable verbose logging for agents
        """
        self.verbose = verbose
        self._agents: Dict[str, Agent] = {}
        self._initialize_agents()
    
    def _initialize_agents(self) -> None:
        """Initialize all agents in the crew."""
        self._agents["threat_intel"] = create_threat_intel_agent(self.verbose)
        self._agents["vulnerability"] = create_vulnerability_agent(self.verbose)
        self._agents["incident_response"] = create_incident_response_agent(self.verbose)
    
    def get_agent(self, agent_name: str) -> Optional[Agent]:
        """Get a specific agent by name."""
        return self._agents.get(agent_name)
    
    async def analyze_threat(
        self,
        threat_data: Dict[str, Any],
        include_vulnerabilities: bool = True,
        include_response_plan: bool = True
    ) -> Dict[str, Any]:
        """
        Perform comprehensive threat analysis.
        
        Args:
            threat_data: Raw threat intelligence data
            include_vulnerabilities: Analyze related CVEs
            include_response_plan: Generate response recommendations
            
        Returns:
            Comprehensive analysis results
        """
        logger.info("Starting comprehensive threat analysis")
        
        tasks = []
        
        # Primary threat analysis task
        threat_task = create_threat_analysis_task(
            agent=self._agents["threat_intel"],
            threat_data=threat_data
        )
        tasks.append(threat_task)
        
        # Extract CVEs and analyze vulnerabilities
        if include_vulnerabilities:
            cves = threat_data.get("cves", [])
            if cves:
                vuln_task = create_cve_analysis_task(
                    agent=self._agents["vulnerability"],
                    cve_data={"cves": cves},
                    organizational_context="Analyze in context of the threat"
                )
                tasks.append(vuln_task)
        
        # Generate incident response plan
        if include_response_plan:
            ir_task = create_incident_response_task(
                agent=self._agents["incident_response"],
                incident_data={
                    "threat_type": threat_data.get("category", "unknown"),
                    "indicators": threat_data.get("iocs", []),
                    "description": threat_data.get("description", "")
                }
            )
            tasks.append(ir_task)
        
        # Create and run crew
        crew = Crew(
            agents=list(self._agents.values()),
            tasks=tasks,
            process=Process.sequential,
            verbose=self.verbose,
            max_rpm=30,
        )
        
        try:
            result = crew.kickoff()
            
            return {
                "status": "completed",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "analysis": self._parse_crew_result(result),
                "agents_used": list(self._agents.keys()),
                "tasks_completed": len(tasks)
            }
            
        except Exception as e:
            logger.error(f"Crew analysis failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    async def investigate_iocs(
        self,
        iocs: List[Dict[str, str]],
        correlate: bool = True
    ) -> Dict[str, Any]:
        """
        Investigate a list of IOCs.
        
        Args:
            iocs: List of IOCs with type and value
            correlate: Attempt to correlate IOCs
            
        Returns:
            Investigation results
        """
        logger.info(f"Investigating {len(iocs)} IOCs")
        
        # Create IOC investigation task
        task = Task(
            description=f"""
            Investigate the following Indicators of Compromise:
            
            IOCs:
            {json.dumps(iocs, indent=2)}
            
            INVESTIGATION REQUIREMENTS:
            1. Validate each IOC
            2. Enrich with context (geolocation, WHOIS, reputation)
            3. Identify relationships between IOCs
            4. Map to known threat actors or campaigns
            5. Assess risk level
            6. Generate detection recommendations
            
            OUTPUT:
            Provide a detailed IOC investigation report with enrichment,
            correlation findings, and recommended actions.
            """,
            expected_output="Comprehensive IOC investigation report",
            agent=self._agents["threat_intel"]
        )
        
        crew = Crew(
            agents=[self._agents["threat_intel"]],
            tasks=[task],
            process=Process.sequential,
            verbose=self.verbose,
        )
        
        try:
            result = crew.kickoff()
            
            return {
                "status": "completed",
                "iocs_analyzed": len(iocs),
                "investigation": self._parse_crew_result(result),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"IOC investigation failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    async def analyze_vulnerability_batch(
        self,
        cve_list: List[str],
        prioritize: bool = True
    ) -> Dict[str, Any]:
        """
        Analyze and prioritize a batch of CVEs.
        
        Args:
            cve_list: List of CVE IDs
            prioritize: Sort by remediation priority
            
        Returns:
            Prioritized vulnerability assessment
        """
        logger.info(f"Analyzing {len(cve_list)} CVEs")
        
        task = Task(
            description=f"""
            Analyze and prioritize the following vulnerabilities:
            
            CVEs: {', '.join(cve_list)}
            
            ANALYSIS REQUIREMENTS:
            1. Look up each CVE for details
            2. Check EPSS scores
            3. Verify CISA KEV status
            4. Search for public exploits
            5. Assess organizational risk
            6. Prioritize by remediation urgency
            
            OUTPUT:
            Provide a prioritized list with:
            - Risk ranking
            - Remediation timeline
            - Specific patch/mitigation steps
            - Quick wins identification
            """,
            expected_output="Prioritized vulnerability assessment",
            agent=self._agents["vulnerability"]
        )
        
        crew = Crew(
            agents=[self._agents["vulnerability"]],
            tasks=[task],
            process=Process.sequential,
            verbose=self.verbose,
        )
        
        try:
            result = crew.kickoff()
            
            return {
                "status": "completed",
                "cves_analyzed": len(cve_list),
                "assessment": self._parse_crew_result(result),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"Vulnerability analysis failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    async def generate_incident_response(
        self,
        incident_description: str,
        incident_type: str,
        affected_systems: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Generate incident response recommendations.
        
        Args:
            incident_description: Description of the incident
            incident_type: Type of incident
            affected_systems: List of affected systems
            
        Returns:
            Incident response plan
        """
        logger.info(f"Generating IR plan for {incident_type}")
        
        incident_data = {
            "description": incident_description,
            "type": incident_type,
            "affected_systems": affected_systems or [],
            "reported_at": datetime.now(timezone.utc).isoformat()
        }
        
        task = create_incident_response_task(
            agent=self._agents["incident_response"],
            incident_data=incident_data
        )
        
        crew = Crew(
            agents=[self._agents["incident_response"]],
            tasks=[task],
            process=Process.sequential,
            verbose=self.verbose,
        )
        
        try:
            result = crew.kickoff()
            
            return {
                "status": "completed",
                "incident_type": incident_type,
                "response_plan": self._parse_crew_result(result),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
            
        except Exception as e:
            logger.error(f"IR generation failed: {e}")
            return {
                "status": "failed",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }
    
    def _parse_crew_result(self, result: Any) -> Dict[str, Any]:
        """
        Parse crew execution result.
        
        Args:
            result: Raw crew result
            
        Returns:
            Parsed result dictionary
        """
        try:
            # If result is string, try to parse as JSON
            if isinstance(result, str):
                # Try to extract JSON
                import re
                json_match = re.search(r'\{[\s\S]*\}', result)
                if json_match:
                    return json.loads(json_match.group())
                return {"raw_result": result}
            
            # If result has raw attribute (CrewAI output)
            if hasattr(result, 'raw'):
                return {"raw_result": result.raw}
            
            # If result is dict
            if isinstance(result, dict):
                return result
            
            return {"raw_result": str(result)}
            
        except Exception as e:
            logger.warning(f"Failed to parse crew result: {e}")
            return {"raw_result": str(result), "parse_error": str(e)}


# ===================
# Standalone Crew Functions
# ===================

async def run_threat_analysis(
    threat_data: Dict[str, Any],
    verbose: bool = False
) -> Dict[str, Any]:
    """
    Run standalone threat analysis.
    
    Args:
        threat_data: Threat data to analyze
        verbose: Enable verbose output
        
    Returns:
        Analysis results
    """
    crew = ThreatIntelCrew(verbose=verbose)
    return await crew.analyze_threat(threat_data)


async def run_ioc_investigation(
    iocs: List[Dict[str, str]],
    verbose: bool = False
) -> Dict[str, Any]:
    """
    Run standalone IOC investigation.
    
    Args:
        iocs: IOCs to investigate
        verbose: Enable verbose output
        
    Returns:
        Investigation results
    """
    crew = ThreatIntelCrew(verbose=verbose)
    return await crew.investigate_iocs(iocs)


async def run_vulnerability_assessment(
    cve_list: List[str],
    verbose: bool = False
) -> Dict[str, Any]:
    """
    Run standalone vulnerability assessment.
    
    Args:
        cve_list: CVEs to analyze
        verbose: Enable verbose output
        
    Returns:
        Assessment results
    """
    crew = ThreatIntelCrew(verbose=verbose)
    return await crew.analyze_vulnerability_batch(cve_list)


async def run_incident_response(
    description: str,
    incident_type: str,
    affected_systems: Optional[List[str]] = None,
    verbose: bool = False
) -> Dict[str, Any]:
    """
    Run standalone incident response generation.
    
    Args:
        description: Incident description
        incident_type: Type of incident
        affected_systems: Affected systems
        verbose: Enable verbose output
        
    Returns:
        Response plan
    """
    crew = ThreatIntelCrew(verbose=verbose)
    return await crew.generate_incident_response(
        description,
        incident_type,
        affected_systems
    )
