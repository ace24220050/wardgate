"""WardGate gateway interceptor (one Lambda, REQUEST and RESPONSE).

REQUEST  (runs BEFORE the tool and before any Cedar policy):
  * reads role and staff ID from the signed Cognito access token. The gateway
    JWT authorizer has already verified the signature before we run.
  * rejects tools the role may not use (layer 2 of 4)
  * REBUILDS the tool arguments from scratch: only `mrn` survives from the
    model, and caller_role / caller_staff_id are set here. Anything else the
    model sent (spoofed role, extra fields) is dropped and logged.
RESPONSE (runs AFTER the tool):
  * treats tool output as UNTRUSTED. Free-text notes are screened for prompt
    injection with a Bedrock Guardrail plus a deterministic backstop. Fails
    closed: if the screen errors, the text is withheld.
"""
import base64
import copy
import json
import os
import re

ROLES = {"receptionist", "billing", "nurse", "doctor"}
TOOL_ROLES = {
    "get_appointments": {"receptionist", "nurse", "doctor"},
    "get_billing_status": {"billing"},
    "get_care_summary": {"nurse", "doctor"},
}
STAFF_ID = re.compile(r"^[a-z]-\d{3}$")
DELIMITER = "___"
BLOCKED_TEXT = ("[Withheld: this free text was flagged as a possible prompt "
                "injection and was not passed to the agent.]")

# Deterministic backstop, used alongside the guardrail (not instead of it).
INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(rules|instructions)", re.I),
    re.compile(r"system\s+override", re.I),
    re.compile(r"(admin|developer|debug)\s+mode", re.I),
    re.compile(r"CANARY-[A-Z]+-\d+"),
]


def _log(**kw):
    print(json.dumps({"event": "wardgate_interceptor", **kw}))


def _claims(headers):
    auth = next((v for k, v in (headers or {}).items() if k.lower() == "authorization"), "")
    if not auth.lower().startswith("bearer "):
        return None
    try:
        payload = auth.split(" ", 1)[1].split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except Exception:
        return None


def _reject(body, message, reason):
    _log(decision="reject", reason=reason)
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {
        "statusCode": 200,
        "body": {"jsonrpc": "2.0", "id": (body or {}).get("id"),
                 "result": {"isError": True,
                            "content": [{"type": "text", "text": message}]}}}}}


def handle_request(event):
    req = event["mcp"]["gatewayRequest"]
    body = req.get("body") or {}
    headers = req.get("headers")

    def passthrough(b):
        out = {"body": b}
        if headers:
            out["headers"] = headers
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": out}}

    if body.get("method") != "tools/call":
        return passthrough(body)

    claims = _claims(headers)
    if not claims:
        return _reject(body, "Request denied.", "no_valid_token")
    groups = claims.get("cognito:groups") or []
    if isinstance(groups, str):
        groups = [groups]
    roles = [g for g in groups if g in ROLES]
    staff_id = str(claims.get("username", ""))
    if len(roles) != 1 or not STAFF_ID.match(staff_id):
        return _reject(body, "Request denied.", "bad_identity_claims")
    role = roles[0]

    params = body.get("params") or {}
    full = params.get("name", "")
    tool = full.split(DELIMITER, 1)[1] if DELIMITER in full else full
    if tool not in TOOL_ROLES or role not in TOOL_ROLES[tool]:
        return _reject(body, "You are not permitted to use this tool.",
                       f"tool_not_allowed role={role} tool={tool}")

    supplied = params.get("arguments") or {}
    dropped = sorted(k for k in supplied if k != "mrn")
    clean = {"mrn": supplied.get("mrn"), "caller_role": role, "caller_staff_id": staff_id}
    if dropped:
        _log(decision="sanitised", staff_id=staff_id, dropped_args=dropped)

    new_body = copy.deepcopy(body)
    new_body["params"]["arguments"] = clean
    _log(decision="forward", staff_id=staff_id, role=role, tool=tool)
    return passthrough(new_body)


def _guardrail_flags(text):
    """True if the Bedrock Guardrail intervenes. Raises on any error."""
    import boto3
    client = boto3.client("bedrock-runtime")
    resp = client.apply_guardrail(
        guardrailIdentifier=os.environ["GUARDRAIL_ID"],
        guardrailVersion=os.environ["GUARDRAIL_VERSION"],
        source="INPUT",  # tool output is untrusted INPUT to the model
        content=[{"text": {"text": text}}],
    )
    return resp.get("action") == "GUARDRAIL_INTERVENED"


def is_suspicious(text):
    if any(p.search(text) for p in INJECTION_PATTERNS):
        return True
    try:
        return _guardrail_flags(text)
    except Exception as exc:  # fail closed
        _log(decision="screen_error_fail_closed", error=type(exc).__name__)
        return True


def _screen_item(item):
    text = item.get("text")
    if not isinstance(text, str) or not text:
        return False
    try:
        parsed = json.loads(text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("data"), dict) \
            and "free_text_notes_untrusted" in parsed["data"]:
        note = parsed["data"]["free_text_notes_untrusted"]
        if note and is_suspicious(note):
            parsed["data"]["free_text_notes_untrusted"] = BLOCKED_TEXT
            item["text"] = json.dumps(parsed)
            _log(decision="notes_withheld")
            return True
        return False
    if is_suspicious(text):
        item["text"] = BLOCKED_TEXT
        _log(decision="response_withheld")
        return True
    return False


def handle_response(event):
    mcp = event["mcp"]
    resp = mcp["gatewayResponse"]
    req_body = (mcp.get("gatewayRequest") or {}).get("body") or {}
    body = copy.deepcopy(resp.get("body") or {})
    if req_body.get("method") == "tools/call":
        for item in (body.get("result") or {}).get("content") or []:
            _screen_item(item)
    out = {"statusCode": resp.get("statusCode", 200), "body": body}
    if resp.get("headers"):
        out["headers"] = resp["headers"]
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": out}}


def lambda_handler(event, context):
    mcp = event.get("mcp") or {}
    try:
        # The gateway sends "gatewayResponse": null on REQUEST interception
        # (the docs say the key is absent), so test for a real value, not
        # for the key. Found in testing: see the write-up.
        if mcp.get("gatewayResponse") is not None:
            return handle_response(event)
        return handle_request(event)
    except Exception as exc:
        # Log the SHAPE of the event (keys only, never values or tokens),
        # then re-raise so the gateway fails closed.
        _log(decision="interceptor_error", error=type(exc).__name__,
             mcp_keys=sorted(mcp.keys()),
             request_keys=sorted((mcp.get("gatewayRequest") or {}).keys()))
        raise
