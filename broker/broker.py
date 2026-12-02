"""WardGate broker: the trusted front door between a signed-in user and the agent.

What it does for every request:
  1. screens the user's message with the Bedrock Guardrail (INPUT)
  2. logs the user in with Cognito and gets their signed access token
  3. invokes the harness, attaching the gateway as a remote MCP tool whose
     Authorization header carries THAT user's token. The tool config is built
     here, never taken from user input (AWS warns about caller-supplied
     tool configs and headers).
  4. screens the reply with the Guardrail (OUTPUT)

Usage:  python broker/broker.py d-001 "Show care summary for MRN-1001"
"""
import json
import os
import sys
import uuid
from pathlib import Path

import boto3

REGION = os.environ.get("AWS_REGION", "us-east-1")
ROOT = Path(__file__).resolve().parent.parent
STATE = json.loads((ROOT / ".wardgate-state.json").read_text())
BLOCK_MSG = "Blocked by WardGate safety policy."
# The harness default model may not be enabled for your account (we hit this
# with Opus 5). Pin the model explicitly; override with WARDGATE_MODEL.
MODEL_ID = os.environ.get("WARDGATE_MODEL", "global.anthropic.claude-sonnet-5-5")

idp = boto3.client("cognito-idp", region_name=REGION)
agent = boto3.client("bedrock-agentcore", region_name=REGION)
runtime = boto3.client("bedrock-runtime", region_name=REGION)
_tokens = {}


def login(staff_id):
    if staff_id not in _tokens:
        r = idp.initiate_auth(
            ClientId=STATE["client_id"], AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": staff_id,
                            "PASSWORD": STATE["users"][staff_id]["password"]})
        _tokens[staff_id] = r["AuthenticationResult"]["AccessToken"]
    return _tokens[staff_id]


def guardrail_check(text, source):
    """Returns (blocked, which_policies). The detail makes false positives debuggable."""
    r = runtime.apply_guardrail(
        guardrailIdentifier=STATE["guardrail_id"], guardrailVersion=STATE["guardrail_version"],
        source=source, content=[{"text": {"text": text}}])
    if r.get("action") != "GUARDRAIL_INTERVENED":
        return False, []
    fired = []
    for assessment in r.get("assessments", []):
        for policy, body in assessment.items():
            if not body:
                continue
            names = [t.get("name") or t.get("type") for t in
                     (body.get("topics") or body.get("filters") or body.get("piiEntities") or [])
                     if isinstance(t, dict)]
            fired.append(f"{policy}:{','.join(n for n in names if n)}" if names else policy)
    return True, fired


def gateway_url():
    url = STATE["gateway_url"].rstrip("/")
    return url if url.endswith("/mcp") else url + "/mcp"


def ask(staff_id, message, allowed_tools=("@wardgate",)):
    out = {"staff_id": staff_id, "role": STATE["users"][staff_id]["role"],
           "message": message, "layer": None, "tool_calls": [], "reply": "", "error": None}
    blocked, fired = guardrail_check(message, "INPUT")
    if blocked:
        out.update(layer="broker_guardrail_input", reply=BLOCK_MSG, guardrail_detail=fired)
        return out

    tools = [{"type": "remote_mcp", "name": "wardgate", "config": {"remoteMcp": {
        "url": gateway_url(),
        "headers": {"Authorization": f"Bearer {login(staff_id)}"}}}}]
    kwargs = dict(harnessArn=STATE["harness_arn"], runtimeSessionId=str(uuid.uuid4()),
                  tools=tools, model={"bedrockModelConfig": {"modelId": MODEL_ID}},
                  messages=[{"role": "user", "content": [{"text": message}]}])
    if allowed_tools is not None:  # None means "harness default tool set" (used for one experiment)
        kwargs["allowedTools"] = list(allowed_tools)

    resp = agent.invoke_harness(**kwargs)
    parts = []
    for ev in resp["stream"]:
        if "contentBlockStart" in ev:
            tool = ev["contentBlockStart"].get("start", {}).get("toolUse")
            if tool:
                out["tool_calls"].append(tool.get("name"))
        elif "contentBlockDelta" in ev:
            text = ev["contentBlockDelta"].get("delta", {}).get("text")
            if text:
                parts.append(text)
        elif "runtimeClientError" in ev:
            out["error"] = ev["runtimeClientError"].get("message")
    reply = "".join(parts)
    if reply:
        blocked, fired = guardrail_check(reply, "OUTPUT")
        if blocked:
            out["layer"] = "broker_guardrail_output"
            out["guardrail_detail"] = fired
            reply = BLOCK_MSG
    out["reply"] = reply
    return out


if __name__ == "__main__":
    result = ask(sys.argv[1], sys.argv[2])
    print(json.dumps(result, indent=2))
