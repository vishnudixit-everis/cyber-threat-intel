"""
Threat Intelligence Agent
=========================
CrewAI agent for collecting and analyzing cyber threat intelligence.

Purpose:
- Collect live threat intelligence from multiple sources
- Analyze and classify threats
- Extract IOCs and map to MITRE ATT&CK
- Generate threat summaries with risk scores

Architecture:
- Uses Groq API with Llama 3 70B for analysis
- Integrates with EXA API for real-time search
- Outputs structured threat intelligence
"""

import json
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from crewai import Agent, Task
from crewai.tools import BaseTool
from langchain_groq import ChatGroq
from pydantic import BaseModel, Field

from app.core.config import get_settings
from app.core.logging import get_logger
from app.prompts.system_prompts import get_threat_intel_prompt, STRUCTURED_THREAT_ANALYSIS

settings = get_settings()
logger = get_logger(__name__)


# ===================
# Tool Definitions
# ===================

class ThreatSearchInput(BaseModel):
    """Input schema for threat search tool."""
    query: str = Field(..., description="Search query for threat intelligence")
    time_range: str = Field(default="7d", description="Time range: 1d, 7d, 30d, 90d")
    max_results: int = Field(default=10, description="Maximum number of results")


class ThreatSearchTool(BaseTool):
    """
    Tool for searching threat intelligence using EXA API.
    
    Searches across security blogs, advisories, and threat reports.
    """
    
    name: str = "threat_search"
    description: str = """
    Search for threat intelligence across security sources.
    Use this to find information about:
    - Specific malware families
    - Threat actor campaigns
    - CVEs and exploits
    - Security incidents
    - Attack techniques
    """
    args_schema: type[BaseModel] = ThreatSearchInput
    
    def _run(self, query: str, time_range: str = "7d", max_results: int = 10) -> str:
        """Execute threat intelligence search."""
        try:
            # In production, this would call EXA API
            # For now, return a structured placeholder
            logger.info(f"Searching threats: {query}")
            
            # Simulated search results structure
            results = {
                "query": query,
                "time_range": time_range,
                "results_count": 0,
                "results": [],
                "note": "EXA API integration required for live data"
            }
            
            return json.dumps(results, indent=2)
            
        except Exception as e:
            logger.error(f"Threat search error: {e}")
            return json.dumps({"error": str(e)})


class IOCExtractorInput(BaseModel):
    """Input schema for IOC extractor tool."""
    text: str = Field(..., description="Text to extract IOCs from")


class IOCExtractorTool(BaseTool):
    """
    Tool for extracting IOCs from threat intelligence text.
    
    Extracts IPs, domains, URLs, hashes, emails, etc.
    """
    
    name: str = "ioc_extractor"
    description: str = """
    Extract Indicators of Compromise (IOCs) from text.
    Identifies and extracts:
    - IP addresses (IPv4/IPv6)
    - Domain names
    - URLs
    - File hashes (MD5, SHA1, SHA256)
    - Email addresses
    - CVE identifiers
    """
    args_schema: type[BaseModel] = IOCExtractorInput
    
    def _run(self, text: str) -> str:
        """Extract IOCs from text using regex patterns."""
        import re
        
        iocs = {
            "ip_addresses": [],
            "domains": [],
            "urls": [],
            "hashes": {
                "md5": [],
                "sha1": [],
                "sha256": []
            },
            "emails": [],
            "cves": []
        }
        
        # IP Address patterns
        ipv4_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        iocs["ip_addresses"] = list(set(re.findall(ipv4_pattern, text)))
        
        # Domain pattern (simplified)
        domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
        potential_domains = re.findall(domain_pattern, text)
        # Filter out common false positives
        excluded = {'example.com', 'localhost.localdomain'}
        iocs["domains"] = list(set([d for d in potential_domains if d.lower() not in excluded]))
        
        # URL pattern
        url_pattern = r'https?://[^\s<>"\'}\])]+'
        iocs["urls"] = list(set(re.findall(url_pattern, text)))
        
        # Hash patterns
        iocs["hashes"]["md5"] = list(set(re.findall(r'\b[a-fA-F0-9]{32}\b', text)))
        iocs["hashes"]["sha1"] = list(set(re.findall(r'\b[a-fA-F0-9]{40}\b', text)))
        iocs["hashes"]["sha256"] = list(set(re.findall(r'\b[a-fA-F0-9]{64}\b', text)))
        
        # Email pattern
        email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
        iocs["emails"] = list(set(re.findall(email_pattern, text)))
        
        # CVE pattern
        cve_pattern = r'CVE-\d{4}-\d{4,7}'
        iocs["cves"] = list(set(re.findall(cve_pattern, text, re.IGNORECASE)))
        
        return json.dumps(iocs, indent=2)


class MITREMappingInput(BaseModel):
    """Input schema for MITRE mapping tool."""
    description: str = Field(..., description="Threat description to map to MITRE ATT&CK")


class MITREMappingTool(BaseTool):
    """
    Tool for mapping threat behaviors to MITRE ATT&CK framework.
    
    Maps threat descriptions to tactics and techniques.
    """
    
    name: str = "mitre_mapper"
    description: str = """
    Map threat behaviors to MITRE ATT&CK framework.
    Identifies relevant:
    - Tactics (TA00XX)
    - Techniques (T1XXX)
    - Sub-techniques (T1XXX.XXX)
    """
    args_schema: type[BaseModel] = MITREMappingInput
    
    def _run(self, description: str) -> str:
        """Map description to MITRE ATT&CK."""
        # Keyword-based mapping (simplified)
        # In production, this would use embeddings and vector search
        
        mappings = {
            "tactics": [],
            "techniques": [],
            "confidence": "medium"
        }
        
        description_lower = description.lower()
        
        # Simple keyword matching for demonstration
        keyword_mappings = {
            "phishing": {"tactic": "TA0001", "technique": "T1566"},
            "spearphishing": {"tactic": "TA0001", "technique": "T1566.001"},
            "credential": {"tactic": "TA0006", "technique": "T1003"},
            "lateral movement": {"tactic": "TA0008", "technique": "T1021"},
            "persistence": {"tactic": "TA0003", "technique": "T1547"},
            "exfiltration": {"tactic": "TA0010", "technique": "T1041"},
            "ransomware": {"tactic": "TA0040", "technique": "T1486"},
            "command and control": {"tactic": "TA0011", "technique": "T1071"},
            "c2": {"tactic": "TA0011", "technique": "T1071"},
            "privilege escalation": {"tactic": "TA0004", "technique": "T1068"},
        }
        
        for keyword, mapping in keyword_mappings.items():
            if keyword in description_lower:
                if mapping["tactic"] not in mappings["tactics"]:
                    mappings["tactics"].append(mapping["tactic"])
                if mapping["technique"] not in mappings["techniques"]:
                    mappings["techniques"].append(mapping["technique"])
        
        return json.dumps(mappings, indent=2)


# ===================
# Agent Definition
# ===================

def create_threat_intel_agent(verbose: bool = False) -> Agent:
    """
    Create the Threat Intelligence Agent.
    
    Args:
        verbose: Enable verbose logging
        
    Returns:
        Configured CrewAI Agent instance
    """
    
    # Initialize LLM
    llm = ChatGroq(
        api_key=settings.GROQ_API_KEY.get_secret_value(),
        model=settings.GROQ_MODEL,
        temperature=settings.GROQ_TEMPERATURE,
        max_tokens=settings.GROQ_MAX_TOKENS,
    )
    
    # Initialize tools
    tools = [
        ThreatSearchTool(),
        IOCExtractorTool(),
        MITREMappingTool(),
    ]
    
    # Create agent
    agent = Agent(
        role="Senior Threat Intelligence Analyst",
        goal="Analyze cyber threats and provide actionable threat intelligence with IOCs and MITRE ATT&CK mapping",
        backstory="""You are a senior threat intelligence analyst with 15+ years of experience 
        in cybersecurity. You have worked at major security vendors and government agencies, 
        analyzing APT groups, malware campaigns, and emerging threats. Your expertise includes 
        threat hunting, malware analysis, and intelligence report writing. You are known for 
        your ability to quickly identify threat patterns and provide actionable intelligence.""",
        tools=tools,
        llm=llm,
        verbose=verbose,
        allow_delegation=False,
        max_iter=5,
        max_rpm=30,  # Rate limit for Groq
    )
    
    return agent


# ===================
# Task Definitions
# ===================

def create_threat_analysis_task(
    agent: Agent,
    threat_data: Dict[str, Any],
    context: Optional[str] = None
) -> Task:
    """
    Create a threat analysis task.
    
    Args:
        agent: The threat intelligence agent
        threat_data: Raw threat data to analyze
        context: Additional context for analysis
        
    Returns:
        Configured CrewAI Task
    """
    
    description = f"""
    Analyze the following threat intelligence data and provide a comprehensive assessment:
    
    THREAT DATA:
    {json.dumps(threat_data, indent=2)}
    
    {f'ADDITIONAL CONTEXT: {context}' if context else ''}
    
    REQUIREMENTS:
    1. Extract all IOCs (IPs, domains, hashes, URLs)
    2. Map behaviors to MITRE ATT&CK framework
    3. Assess severity and calculate risk score
    4. Provide actionable recommendations
    
    {STRUCTURED_THREAT_ANALYSIS}
    """
    
    task = Task(
        description=description,
        expected_output="A JSON object containing the complete threat analysis with IOCs, MITRE mapping, severity assessment, and recommendations",
        agent=agent,
    )
    
    return task


def create_threat_hunting_task(
    agent: Agent,
    hunt_query: str,
    scope: Optional[str] = None
) -> Task:
    """
    Create a threat hunting task.
    
    Args:
        agent: The threat intelligence agent
        hunt_query: What to hunt for
        scope: Scope limitations
        
    Returns:
        Configured CrewAI Task
    """
    
    description = f"""
    Conduct threat hunting based on the following query:
    
    HUNT QUERY: {hunt_query}
    {f'SCOPE: {scope}' if scope else ''}
    
    OBJECTIVES:
    1. Search for relevant threat intelligence
    2. Identify potential indicators of compromise
    3. Correlate findings with known threat actors
    4. Provide hunting hypotheses and detection strategies
    
    OUTPUT:
    Provide a structured threat hunting report including:
    - Search findings summary
    - Identified IOCs and their context
    - Related threats and campaigns
    - Recommended detection rules
    - Next steps for investigation
    """
    
    task = Task(
        description=description,
        expected_output="A comprehensive threat hunting report with findings, IOCs, and detection recommendations",
        agent=agent,
    )
    
    return task


# ===================
# Utility Functions
# ===================

def parse_agent_response(response: str) -> Dict[str, Any]:
    """
    Parse agent response into structured data.
    
    Args:
        response: Raw agent response string
        
    Returns:
        Parsed response dictionary
    """
    try:
        # Try to extract JSON from response
        import re
        json_match = re.search(r'\{[\s\S]*\}', response)
        if json_match:
            return json.loads(json_match.group())
        
        # If no JSON found, return as text
        return {"raw_response": response}
        
    except json.JSONDecodeError as e:
        logger.warning(f"Failed to parse JSON response: {e}")
        return {"raw_response": response, "parse_error": str(e)}


def calculate_risk_score(analysis: Dict[str, Any]) -> float:
    """
    Calculate risk score from threat analysis.
    
    Args:
        analysis: Parsed threat analysis
        
    Returns:
        Risk score 0-100
    """
    score = 0.0
    
    # Severity contribution (0-30)
    severity_scores = {
        "critical": 30,
        "high": 23,
        "medium": 15,
        "low": 8,
        "info": 0
    }
    severity = analysis.get("severity", "medium").lower()
    score += severity_scores.get(severity, 15)
    
    # Confidence contribution (0-20)
    confidence = analysis.get("confidence", 0.5)
    score += confidence * 20
    
    # IOC count contribution (0-25)
    iocs = analysis.get("iocs_extracted", [])
    ioc_score = min(len(iocs) * 2.5, 25)
    score += ioc_score
    
    # MITRE mapping contribution (0-25)
    mitre = analysis.get("mitre_attack", {})
    technique_count = len(mitre.get("techniques", []))
    mitre_score = min(technique_count * 5, 25)
    score += mitre_score
    
    return min(score, 100.0)
