from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
import uuid
import time

class RedactionMap(BaseModel):
    original_fields: List[str] = []
    redacted_fields: List[str] = []

class IntakePayload(BaseModel):
    name: str
    dob: str
    contact: str
    symptoms: str
    allergies: Optional[str] = None

class AgentPayload(BaseModel):
    type: str  # e.g., "triage_result", "service_codes", "invoice"
    data: Dict[str, Any] # Flexible payload for agent-specific data

class AgentMessage(BaseModel):
    message_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    sender: str
    recipient: str
    patient_token: str
    payload: AgentPayload
    redaction_map: Optional[RedactionMap] = None
    timestamp: float = Field(default_factory=lambda: time.time())

# Used for the Timeline UI
class TimelineEvent(BaseModel):
    id: str
    timestamp: float
    sender: str
    recipient: str
    decision: str
    summary: str
    details: Dict[str, Any]
    is_breach: bool = False

# Used for the Audit Log UI
class AuditLogEntry(BaseModel):
    timestamp: float
    message_id: str
    from_agent: str
    to_agent: str
    decision: str
    hash_signature: str
    policy_id: str