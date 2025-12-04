import hashlib
import json
import uuid

def generate_hash(data_dict: dict) -> str:
    """Generates SHA-256 hash for audit logs."""
    # Sort keys to ensure consistent hashing
    raw_str = json.dumps(data_dict, sort_keys=True, default=str)
    return hashlib.sha256(raw_str.encode()).hexdigest()

def generate_patient_token() -> str:
    """Generates a pseudonymous token like pt_1023"""
    return f"pt_{str(uuid.uuid4())[:4]}"

def mock_pii_redaction(text: str) -> str:
    """
    TEMPORARY: If Privacy Layer isn't ready, use this.
    Simple mock that replaces common names with REDACTED.
    """
    # In a real scenario, Person B's code handles this
    return f"REDACTED_CONTENT"