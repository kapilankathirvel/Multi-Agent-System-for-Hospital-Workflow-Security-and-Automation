# Role-Based Access Control Matrix
RBAC_POLICY = {
    "IntakeAgent": {
        "can_message": ["RecordsAgent", "DiagnosticsAgent"],
        "policy_id": "POL_INTAKE_01"
    },
    "RecordsAgent": {
        "can_message": ["DiagnosticsAgent", "BillingAgent", "IntakeAgent"],
        "policy_id": "POL_RECORDS_01"
    },
    "DiagnosticsAgent": {
        "can_message": ["BillingAgent", "RecordsAgent"],
        "policy_id": "POL_DIAG_01"
    },
    "BillingAgent": {
        "can_message": ["RecordsAgent"], # Billing generally only queries records or sends invoice
        "policy_id": "POL_BILL_01"
    },
    "Orchestrator": {
        "can_message": ["IntakeAgent", "RecordsAgent", "DiagnosticsAgent", "BillingAgent"],
        "policy_id": "POL_SYS_ADMIN"
    }
}

def check_rbac(sender: str, recipient: str) -> tuple[bool, str]:
    """
    Returns (is_allowed, policy_id)
    """
    sender_policy = RBAC_POLICY.get(sender)
    
    if not sender_policy:
        return False, "UNKNOWN_SENDER"
        
    if recipient in sender_policy["can_message"]:
        return True, sender_policy["policy_id"]
        
    return False, sender_policy["policy_id"]