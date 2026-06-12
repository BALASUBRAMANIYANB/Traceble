from pydantic import BaseModel
from typing import List, Optional, Dict, Any

class EventModel(BaseModel):
    timestamp: str
    source: str
    event_type: str
    description: str
    severity: Optional[str] = 'info'
    flags: Optional[str] = ''
    raw: Optional[Dict[str, Any]] = None
    threat_intel: Optional[Dict[str, Any]] = None

class InvestigationResponse(BaseModel):
    case_id: str
    total_events: int
    severity_counts: Dict[str, int]
    report: str
