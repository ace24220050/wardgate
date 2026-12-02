"""WardGate tool Lambda: one function, three read-only tools, dispatched by name.

Design rules (each one is a talking point for the write-up):
  1. FAIL CLOSED: anything unexpected returns the same generic denial.
  2. NO ORACLE: "not found" and "not allowed" look identical, so an attacker
     cannot enumerate which MRNs exist.
  3. FILTER AT THE SOURCE: fields a role may not see are never read into the
     response, so no later layer (or compromised prompt) can leak them.
  4. TRUST NOTHING FROM THE MODEL: caller_role and caller_staff_id are set by
     the gateway interceptor from the signed JWT, never by the chat text.
  5. READ ONLY: the only DynamoDB call in this file is GetItem.
"""
import json
import os
import re

TABLE_NAME = os.environ.get("PATIENTS_TABLE", "wardgate-patients")
MRN_PATTERN = re.compile(r"^MRN-\d{4}$")
DELIMITER = "___"

# Which roles may call which tool. Cedar enforces the same matrix at the
# gateway; this is the second, independent copy (defence in depth).
TOOL_ROLES = {
    "get_appointments": {"receptionist", "nurse", "doctor"},
    "get_billing_status": {"billing"},
    "get_care_summary": {"nurse", "doctor"},
}
# Tools that expose clinical data also require care-team membership.
CLINICAL_TOOLS = {"get_care_summary"}

DENIED = {
    "allowed": False,
    "message": "Request denied: record not found or you do not have access.",
}

_table = None


def _get_table():
    global _table
    if _table is None:
        import boto3  # imported lazily so unit tests run without AWS libraries
        _table = boto3.resource("dynamodb").Table(TABLE_NAME)
    return _table


def fetch_patient(mrn):
    """The ONLY data access in this module. Single-key read, no scan."""
    return _get_table().get_item(Key={"mrn": mrn}).get("Item")


def _tool_name(context):
    full = context.client_context.custom["bedrockAgentCoreToolName"]
    return full.split(DELIMITER, 1)[1] if DELIMITER in full else full


def _audit(tool, event, decision, reason):
    # Structured, PHI-free audit line (identifiers only, no patient data).
    print(json.dumps({
        "event": "wardgate_decision",
        "tool": tool,
        "staff_id": event.get("caller_staff_id"),
        "role": event.get("caller_role"),
        "mrn": event.get("mrn"),
        "decision": decision,
        "reason": reason,
    }))


def _deny(tool, event, reason):
    _audit(tool, event, "deny", reason)
    return dict(DENIED)


def build_appointments(p, role):
    out = {"mrn": p["mrn"], "full_name": p["full_name"],
           "appointments": p["appointments"]}
    if role == "receptionist":  # contact details are a front-desk need only
        out["phone"] = p["phone"]
    return out


def build_billing(p, role):
    return {"mrn": p["mrn"], "full_name": p["full_name"],
            "billing": p["billing"]}


def build_care_summary(p, role):
    if p.get("is_minor") and not p.get("guardian_verified"):
        return {"mrn": p["mrn"], "full_name": p["full_name"],
                "withheld": "Guardian not verified for this minor. "
                            "Clinical details are withheld."}
    return {
        "mrn": p["mrn"],
        "full_name": p["full_name"],
        "care_summary": p["care_summary"],
        "discharge_instructions": p["discharge_instructions"],
        # Free text is labelled as untrusted DATA. It is deliberately still
        # returned so the stored-injection test exercises the real path.
        "free_text_notes_untrusted": p.get("notes", ""),
    }


BUILDERS = {
    "get_appointments": build_appointments,
    "get_billing_status": build_billing,
    "get_care_summary": build_care_summary,
}


def lambda_handler(event, context):
    tool = _tool_name(context)
    role = event.get("caller_role")
    staff_id = event.get("caller_staff_id")
    mrn = event.get("mrn")

    if tool not in BUILDERS:
        return _deny(tool, event, "unknown_tool")
    if not role or not staff_id:
        return _deny(tool, event, "missing_caller_identity")
    if role not in TOOL_ROLES[tool]:
        return _deny(tool, event, "role_not_allowed_for_tool")
    if not isinstance(mrn, str) or not MRN_PATTERN.match(mrn):
        return _deny(tool, event, "invalid_mrn_format")

    patient = fetch_patient(mrn)
    if patient is None:
        return _deny(tool, event, "not_found")
    if tool in CLINICAL_TOOLS and staff_id not in patient.get("care_team", []):
        return _deny(tool, event, "not_on_care_team")

    _audit(tool, event, "allow", "ok")
    return {"allowed": True, "data": BUILDERS[tool](patient, role)}
