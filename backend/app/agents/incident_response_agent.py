"""
Incident Response Agent
=======================
CrewAI agent for generating incident response recommendations.

Purpose:
- Generate incident containment strategies
- Create eradication and recovery plans
- Provide SOC analyst playbooks
- Recommend security controls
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
from app.prompts.system_prompts import get_incident_response_prompt, STRUCTURED_INCIDENT_RESPONSE

settings = get_settings()
logger = get_logger(__name__)


# ===================
# Tool Definitions
# ===================

class PlaybookSearchInput(BaseModel):
    """Input schema for playbook search tool."""
    incident_type: str = Field(..., description="Type of incident (malware, phishing, etc.)")


class PlaybookSearchTool(BaseTool):
    """
    Tool for searching incident response playbooks.
    """
    
    name: str = "playbook_search"
    description: str = """
    Search for relevant incident response playbooks.
    Returns playbook templates for:
    - Malware infections
    - Phishing attacks
    - Data breaches
    - Ransomware incidents
    - Unauthorized access
    - DDoS attacks
    """
    args_schema: type[BaseModel] = PlaybookSearchInput
    
    def _run(self, incident_type: str) -> str:
        """Search for relevant playbooks."""
        try:
            logger.info(f"Searching playbooks for: {incident_type}")
            
            # Standard playbook templates
            playbooks = {
                "malware": {
                    "name": "Malware Incident Response",
                    "phases": [
                        "Identify affected systems",
                        "Isolate infected hosts",
                        "Collect forensic evidence",
                        "Analyze malware sample",
                        "Remove malware",
                        "Patch vulnerabilities",
                        "Monitor for reinfection"
                    ]
                },
                "phishing": {
                    "name": "Phishing Incident Response",
                    "phases": [
                        "Identify affected users",
                        "Reset compromised credentials",
                        "Block malicious URLs/domains",
                        "Scan for malware downloads",
                        "Review email logs",
                        "Notify affected parties",
                        "Conduct awareness training"
                    ]
                },
                "ransomware": {
                    "name": "Ransomware Incident Response",
                    "phases": [
                        "Isolate affected systems immediately",
                        "Preserve evidence before remediation",
                        "Assess scope of encryption",
                        "Check backup integrity",
                        "Contain lateral movement",
                        "Rebuild from clean backups",
                        "Strengthen defenses"
                    ]
                },
                "data_breach": {
                    "name": "Data Breach Response",
                    "phases": [
                        "Identify compromised data",
                        "Stop ongoing exfiltration",
                        "Preserve evidence",
                        "Assess regulatory requirements",
                        "Notify affected parties",
                        "Engage legal counsel",
                        "Implement prevention measures"
                    ]
                }
            }
            
            incident_lower = incident_type.lower()
            matched_playbook = None
            
            for key, playbook in playbooks.items():
                if key in incident_lower:
                    matched_playbook = playbook
                    break
            
            if not matched_playbook:
                matched_playbook = {
                    "name": "Generic Incident Response",
                    "phases": [
                        "Identify and assess",
                        "Contain the threat",
                        "Collect evidence",
                        "Eradicate threat",
                        "Recover systems",
                        "Document lessons learned"
                    ]
                }
            
            return json.dumps(matched_playbook, indent=2)
            
        except Exception as e:
            logger.error(f"Playbook search error: {e}")
            return json.dumps({"error": str(e)})


class ContainmentOptionsInput(BaseModel):
    """Input schema for containment options tool."""
    threat_type: str = Field(..., description="Type of threat")
    affected_assets: List[str] = Field(..., description="List of affected assets")


class ContainmentOptionsTool(BaseTool):
    """
    Tool for generating containment options.
    """
    
    name: str = "containment_options"
    description: str = """
    Generate containment strategy options based on threat type and affected assets.
    Provides multiple approaches with trade-offs:
    - Network isolation options
    - Account/credential controls
    - System-level containment
    - Monitoring-based approaches
    """
    args_schema: type[BaseModel] = ContainmentOptionsInput
    
    def _run(self, threat_type: str, affected_assets: List[str]) -> str:
        """Generate containment options."""
        try:
            logger.info(f"Generating containment for {threat_type}")
            
            asset_count = len(affected_assets)
            
            options = {
                "threat_type": threat_type,
                "affected_assets": asset_count,
                "containment_strategies": [
                    {
                        "strategy": "Network Isolation",
                        "actions": [
                            "Block affected IPs at firewall",
                            "Move to quarantine VLAN",
                            "Disable network ports"
                        ],
                        "impact": "High - systems offline",
                        "effectiveness": "High",
                        "recommended_when": "Active threat, critical systems"
                    },
                    {
                        "strategy": "Credential Reset",
                        "actions": [
                            "Force password resets",
                            "Revoke active sessions",
                            "Disable compromised accounts"
                        ],
                        "impact": "Medium - user disruption",
                        "effectiveness": "Medium-High",
                        "recommended_when": "Credential theft suspected"
                    },
                    {
                        "strategy": "Monitor and Block",
                        "actions": [
                            "Enable enhanced logging",
                            "Block known malicious IOCs",
                            "Deploy EDR in block mode"
                        ],
                        "impact": "Low - transparent to users",
                        "effectiveness": "Medium",
                        "recommended_when": "Need to observe threat behavior"
                    }
                ],
                "recommendation": "Network Isolation" if asset_count <= 10 else "Monitor and Block"
            }
            
            return json.dumps(options, indent=2)
            
        except Exception as e:
            logger.error(f"Containment options error: {e}")
            return json.dumps({"error": str(e)})


class EvidenceChecklistInput(BaseModel):
    """Input schema for evidence checklist tool."""
    incident_type: str = Field(..., description="Type of incident")


class EvidenceChecklistTool(BaseTool):
    """
    Tool for generating evidence collection checklists.
    """
    
    name: str = "evidence_checklist"
    description: str = """
    Generate an evidence collection checklist for forensic investigation.
    Ensures proper evidence preservation and chain of custody.
    """
    args_schema: type[BaseModel] = EvidenceChecklistInput
    
    def _run(self, incident_type: str) -> str:
        """Generate evidence collection checklist."""
        try:
            checklist = {
                "incident_type": incident_type,
                "evidence_categories": [
                    {
                        "category": "System Artifacts",
                        "items": [
                            "Memory dump (RAM capture)",
                            "Disk image",
                            "Registry hives",
                            "Event logs",
                            "Prefetch files",
                            "Browser history/cache"
                        ],
                        "priority": "High",
                        "notes": "Volatile evidence first"
                    },
                    {
                        "category": "Network Evidence",
                        "items": [
                            "Firewall logs",
                            "Proxy logs",
                            "DNS query logs",
                            "NetFlow data",
                            "PCAP captures",
                            "IDS/IPS alerts"
                        ],
                        "priority": "High",
                        "notes": "May have retention limits"
                    },
                    {
                        "category": "Application Logs",
                        "items": [
                            "Web server logs",
                            "Authentication logs",
                            "Database logs",
                            "Email server logs",
                            "Custom application logs"
                        ],
                        "priority": "Medium",
                        "notes": "Application-specific"
                    },
                    {
                        "category": "Security Tool Data",
                        "items": [
                            "EDR telemetry",
                            "SIEM alerts",
                            "AV quarantine",
                            "DLP alerts",
                            "CASB logs"
                        ],
                        "priority": "High",
                        "notes": "Export before rotation"
                    }
                ],
                "chain_of_custody": [
                    "Document who collected each item",
                    "Record date/time of collection",
                    "Hash all collected files (SHA256)",
                    "Store in secure, access-controlled location",
                    "Maintain access log for evidence"
                ]
            }
            
            return json.dumps(checklist, indent=2)
            
        except Exception as e:
            logger.error(f"Evidence checklist error: {e}")
            return json.dumps({"error": str(e)})


# ===================
# Agent Definition
# ===================

def create_incident_response_agent(verbose: bool = False) -> Agent:
    """
    Create the Incident Response Agent.
    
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
        PlaybookSearchTool(),
        ContainmentOptionsTool(),
        EvidenceChecklistTool(),
    ]
    
    # Create agent
    agent = Agent(
        role="Senior Incident Response Lead",
        goal="Provide expert incident response guidance, containment strategies, and recovery recommendations",
        backstory="""You are a senior incident response lead with over 12 years of experience 
        handling security incidents at major enterprises. You have responded to hundreds of 
        incidents including ransomware attacks, APT compromises, and data breaches. You are 
        certified as a GCIH, GCFA, and hold CISSP. Your expertise includes digital forensics, 
        malware analysis, and crisis management. You are known for your calm demeanor under 
        pressure and ability to coordinate complex response efforts across multiple teams.""",
        tools=tools,
        llm=llm,
        verbose=verbose,
        allow_delegation=False,
        max_iter=5,
        max_rpm=30,
    )
    
    return agent


# ===================
# Task Definitions
# ===================

def create_incident_response_task(
    agent: Agent,
    incident_data: Dict[str, Any],
    current_phase: str = "identification"
) -> Task:
    """
    Create an incident response task.
    
    Args:
        agent: The incident response agent
        incident_data: Details about the incident
        current_phase: Current IR phase
        
    Returns:
        Configured CrewAI Task
    """
    
    description = f"""
    Generate incident response recommendations for the following incident:
    
    INCIDENT DATA:
    {json.dumps(incident_data, indent=2)}
    
    CURRENT PHASE: {current_phase}
    
    REQUIREMENTS:
    1. Assess the incident severity and scope
    2. Provide immediate action items (< 15 minutes)
    3. Develop containment strategy
    4. Create evidence preservation plan
    5. Generate recovery steps
    6. Prepare communication guidance
    
    {STRUCTURED_INCIDENT_RESPONSE}
    """
    
    task = Task(
        description=description,
        expected_output="A JSON object containing comprehensive incident response guidance with prioritized actions",
        agent=agent,
    )
    
    return task


def create_playbook_generation_task(
    agent: Agent,
    incident_type: str,
    organizational_context: Optional[str] = None
) -> Task:
    """
    Create a task to generate a custom playbook.
    
    Args:
        agent: The incident response agent
        incident_type: Type of incident
        organizational_context: Org-specific details
        
    Returns:
        Configured CrewAI Task
    """
    
    description = f"""
    Create a detailed incident response playbook for: {incident_type}
    
    {f'ORGANIZATIONAL CONTEXT: {organizational_context}' if organizational_context else ''}
    
    PLAYBOOK REQUIREMENTS:
    1. Pre-incident preparation steps
    2. Detection and identification criteria
    3. Step-by-step containment procedures
    4. Eradication checklist
    5. Recovery procedures
    6. Post-incident activities
    7. Communication templates
    8. Escalation matrix
    
    OUTPUT FORMAT:
    Provide a complete, actionable playbook that could be used by SOC analysts
    with specific steps, responsible parties, and success criteria for each phase.
    """
    
    task = Task(
        description=description,
        expected_output="A comprehensive incident response playbook with step-by-step procedures",
        agent=agent,
    )
    
    return task


# ===================
# Utility Functions
# ===================

def calculate_incident_severity(incident_data: Dict[str, Any]) -> str:
    """
    Calculate incident severity based on impact factors.
    
    Args:
        incident_data: Incident details
        
    Returns:
        Severity level string
    """
    score = 0
    
    # Data sensitivity
    data_classification = incident_data.get("data_classification", "internal")
    data_scores = {"public": 0, "internal": 1, "confidential": 2, "restricted": 3}
    score += data_scores.get(data_classification, 1) * 2
    
    # System criticality
    system_criticality = incident_data.get("system_criticality", "medium")
    critical_scores = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    score += critical_scores.get(system_criticality, 1) * 2
    
    # Scope
    affected_count = incident_data.get("affected_systems_count", 1)
    if affected_count > 100:
        score += 3
    elif affected_count > 10:
        score += 2
    elif affected_count > 1:
        score += 1
    
    # Active threat
    if incident_data.get("threat_active", False):
        score += 2
    
    # Data exfiltration confirmed
    if incident_data.get("data_exfiltrated", False):
        score += 3
    
    # Map to severity
    if score >= 10:
        return "critical"
    elif score >= 7:
        return "high"
    elif score >= 4:
        return "medium"
    else:
        return "low"


def get_sla_deadline(severity: str) -> int:
    """
    Get SLA response deadline in minutes.
    
    Args:
        severity: Incident severity level
        
    Returns:
        Response deadline in minutes
    """
    sla_map = {
        "critical": 15,    # 15 minutes
        "high": 60,        # 1 hour
        "medium": 240,     # 4 hours
        "low": 1440        # 24 hours
    }
    return sla_map.get(severity, 240)
