"""Call the gateway directly (no harness) to see exactly where a failure is.

Run:  python scripts/debug_gateway.py d-001
Prints the HTTP status and body for: initialize, tools/list, tools/call.
Never prints the token.
"""
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent.parent
S = json.loads((ROOT / ".wardgate-state.json").read_text())
staff = sys.argv[1] if len(sys.argv) > 1 else "d-001"
region = "us-east-1"

idp = boto3.client("cognito-idp", region_name=region)
token = idp.initiate_auth(
    ClientId=S["client_id"], AuthFlow="USER_PASSWORD_AUTH",
    AuthParameters={"USERNAME": staff, "PASSWORD": S["users"][staff]["password"]},
)["AuthenticationResult"]["AccessToken"]

url = S["gateway_url"].rstrip("/")
url = url if url.endswith("/mcp") else url + "/mcp"
print("Gateway URL:", url, "\n")


def post(label, body):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json",
                 "Accept": "application/json, text/event-stream"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            print(f"--- {label}: HTTP {r.status}\n{r.read().decode()[:1500]}\n")
    except urllib.error.HTTPError as e:
        print(f"--- {label}: HTTP {e.code}\n{e.read().decode()[:1500]}\n")


post("initialize", {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {},
    "clientInfo": {"name": "debug", "version": "1"}}})
post("tools/list", {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
post("tools/call", {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
    "name": "records___get_care_summary", "arguments": {"mrn": "MRN-1001"}}})
