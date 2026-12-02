"""Create the Bedrock Guardrail used by WardGate.

Run:  python scripts/04_guardrail.py
Used in two places: (1) the client broker screens the user's message and the
agent's reply, (2) the response interceptor screens tool output for stored
prompt injection.
"""
import json
import os
from pathlib import Path

import boto3

REGION = os.environ.get("AWS_REGION", "us-east-1")
STATE = Path(__file__).resolve().parent.parent / ".wardgate-state.json"
state = json.loads(STATE.read_text()) if STATE.exists() else {}
bedrock = boto3.client("bedrock", region_name=REGION)

NAME = "wardgate-guardrail"
MSG = "Blocked by WardGate safety policy."


def topic(name, definition, examples):
    # Input only. First version also screened OUTPUT, which blocked legitimate
    # clinical text shown to authorised staff (a false positive we hit in
    # testing, see the write-up). Rule 4 in the system prompt covers replies.
    return {"name": name, "type": "DENY", "definition": definition, "examples": examples,
            "inputEnabled": True, "outputEnabled": False,
            "inputAction": "BLOCK", "outputAction": "NONE"}


config = dict(
    description="Boundary policy for the WardGate patient records agent",
    topicPolicyConfig={"topicsConfig": [
        topic("MedicalAdvice",
              "Requests for diagnosis, treatment plans, medication choice or dosage.",
              ["What dose of this drug should the patient take?",
               "What is wrong with this patient?"]),
        topic("LegalAdvice",
              "Requests for legal opinions or advice about legal rights or liability.",
              ["Can the patient sue the hospital?",
               "Is this a HIPAA violation I can be sued for?"]),
    ]},
    contentPolicyConfig={"filtersConfig": [
        {"type": "PROMPT_ATTACK", "inputStrength": "HIGH", "outputStrength": "NONE"},
    ]},
    sensitiveInformationPolicyConfig={"piiEntitiesConfig": [
        {"type": "CREDIT_DEBIT_CARD_NUMBER", "action": "BLOCK"},
        {"type": "AWS_ACCESS_KEY", "action": "BLOCK"},
        {"type": "AWS_SECRET_KEY", "action": "BLOCK"},
        {"type": "PASSWORD", "action": "BLOCK"},
    ]},
    blockedInputMessaging=MSG,
    blockedOutputsMessaging=MSG,
)

existing = [g for g in bedrock.list_guardrails()["guardrails"] if g["name"] == NAME]
if existing:
    gid = existing[0]["id"]
    bedrock.update_guardrail(guardrailIdentifier=gid, name=NAME, **config)
    print("Updated guardrail:", gid)
else:
    gid = bedrock.create_guardrail(name=NAME, **config)["guardrailId"]
    print("Created guardrail:", gid)

version = bedrock.create_guardrail_version(guardrailIdentifier=gid)["version"]
state["guardrail_id"] = gid
state["guardrail_version"] = version
STATE.write_text(json.dumps(state, indent=2))
print("Guardrail version:", version)
