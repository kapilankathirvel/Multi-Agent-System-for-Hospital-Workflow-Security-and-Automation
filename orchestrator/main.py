from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from typing import List
import uuid
import time

# Local imports
from models import IntakePayload, AgentMessage, TimelineEvent, AuditLogEntry, RedactionMap
from rbac import check_rbac
from utils import generate_hash, generate_patient_token, mock_pii_redaction

app = FastAPI(title="Hospital Orchestrator")

# --- CORS SETUP (Crucial for Frontend) ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], # Allow all for hackathon simplicity
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- IN-MEMORY STATE ---
AUDIT_LOGS: List[AuditLogEntry] = []
TIMELINE: List[TimelineEvent] = []
ANOMALY_SCORE = 0
BREACH_MODE = False

# --- ROUTES ---

@app.get("/")
def health_check():
    return {"status": "Orchestrator Online", "anomaly_score": ANOMALY_SCORE}

@app.post("/intake")
async def process_intake(payload: IntakePayload):
    """
    Receives raw data from UI.
    1. Sends to Privacy Layer (Mocked here).
    2. Generates Patient Token.
    3. Forwards to IntakeAgent.
    """
    global ANOMALY_SCORE
    
    # 1. Mock Privacy Layer (Replace with API call to Person B later)
    patient_token = generate_patient_token()
    
    # 2. Create Message for Intake Agent
    msg = AgentMessage(
        sender="Orchestrator",
        recipient="IntakeAgent",
        patient_token=patient_token,
        payload={
            "type": "new_visit",
            "data": {
                "symptoms": payload.symptoms,
                "triage": "pending"
            }
        },
        redaction_map=RedactionMap(
            original_fields=["name", "dob"],
            redacted_fields=["REDACTED:NAME", "REDACTED:DOB"]
        )
    )
    
    # 3. Log to Timeline
    log_to_timeline(msg, "Allowed", "New Patient Intake Started")
    log_audit(msg, "Allowed", "POL_SYS_ADMIN")
    
    return {
        "status": "success", 
        "patient_token": patient_token,
        "message": "Data sanitized and forwarded to IntakeAgent"
    }

@app.post("/agent-message")
async def route_agent_message(message: AgentMessage):
    """
    Main Router. Agents send messages here.
    Orchestrator checks RBAC -> Logs -> Forwards.
    """
    global ANOMALY_SCORE, BREACH_MODE

    # 1. Breach Simulation Check
    if BREACH_MODE:
        # In breach mode, we assume PII leaked
        ANOMALY_SCORE += 50
        log_to_timeline(message, "Quarantined", "BREACH DETECTED: PII LEAK", is_breach=True)
        log_audit(message, "Quarantined", "BREACH_PROTOCOL")
        return {"status": "quarantined", "reason": "Privacy Breach Detected"}

    # 2. RBAC Check
    allowed, policy_id = check_rbac(message.sender, message.recipient)
    
    if not allowed:
        ANOMALY_SCORE += 10
        log_to_timeline(message, "Blocked", f"Unauthorized Access Attempt: {message.sender} -> {message.recipient}")
        log_audit(message, "Blocked", policy_id)
        return {"status": "blocked", "reason": "RBAC Violation"}

    # 3. Success Flow
    log_to_timeline(message, "Allowed", f"Message routed: {message.payload.type}")
    log_audit(message, "Allowed", policy_id)
    
    # TODO: In a real system, you would perform an HTTP POST to the recipient Agent here.
    # requests.post(f"http://{message.recipient}/receive", json=message.dict())
    
    return {"status": "routed", "decision": "Allowed"}

# --- SIMULATION CONTROL ENDPOINTS ---

@app.post("/simulate-breach")
def set_breach_mode(enabled: bool):
    global BREACH_MODE, ANOMALY_SCORE
    BREACH_MODE = enabled
    if enabled:
        ANOMALY_SCORE += 50
        TIMELINE.append(TimelineEvent(
            id=str(uuid.uuid4()),
            timestamp=time.time(),
            sender="System",
            recipient="Admin",
            decision="Alert",
            summary="!!! BREACH MODE ACTIVATED !!!",
            details={"info": "System is now detecting PII leaks"},
            is_breach=True
        ))
    return {"breach_mode": BREACH_MODE}

@app.post("/reset")
def reset_system():
    global AUDIT_LOGS, TIMELINE, ANOMALY_SCORE, BREACH_MODE
    AUDIT_LOGS = []
    TIMELINE = []
    ANOMALY_SCORE = 0
    BREACH_MODE = False
    return {"status": "System Reset"}

# --- DATA RETRIEVAL FOR UI ---

@app.get("/timeline")
def get_timeline():
    # Return reversed so newest is top
    return sorted(TIMELINE, key=lambda x: x.timestamp, reverse=True)

@app.get("/audit-log")
def get_audit_logs():
    return sorted(AUDIT_LOGS, key=lambda x: x.timestamp, reverse=True)

# --- INTERNAL HELPERS ---

def log_to_timeline(msg: AgentMessage, decision: str, summary: str, is_breach: bool = False):
    event = TimelineEvent(
        id=msg.message_id,
        timestamp=time.time(),
        sender=msg.sender,
        recipient=msg.recipient,
        decision=decision,
        summary=summary,
        details=msg.dict(),
        is_breach=is_breach
    )
    TIMELINE.append(event)

def log_audit(msg: AgentMessage, decision: str, policy_id: str):
    entry = AuditLogEntry(
        timestamp=time.time(),
        message_id=msg.message_id,
        from_agent=msg.sender,
        to_agent=msg.recipient,
        decision=decision,
        hash_signature=generate_hash(msg.dict()),
        policy_id=policy_id
    )
    AUDIT_LOGS.append(entry)