"""Deploy the interceptor Lambda, the AgentCore Gateway, and the tool target.

Run:  python scripts/05_gateway.py   (after 02, 03 and 04)
Result: an MCP gateway that
  1. accepts only valid Cognito JWTs (CUSTOM_JWT authorizer, our app client)
  2. runs the interceptor on every call (REQUEST and RESPONSE)
  3. exposes exactly three read-only tools from the wardgate-tools Lambda
"""
import io
import json
import os
import time
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = ROOT / ".wardgate-state.json"
state = json.loads(STATE_FILE.read_text())
for key in ("user_pool_id", "client_id", "guardrail_id", "guardrail_version"):
    assert key in state, f"Missing {key}: run scripts 03 and 04 first"

iam = boto3.client("iam")
lam = boto3.client("lambda", region_name=REGION)
ctl = boto3.client("bedrock-agentcore-control", region_name=REGION)
account = boto3.client("sts").get_caller_identity()["Account"]


def ensure_role(name, trust_service, inline_name, inline_doc, managed=None):
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": trust_service}, "Action": "sts:AssumeRole"}]}
    try:
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))
    except iam.exceptions.EntityAlreadyExistsException:
        pass
    if managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=managed)
    iam.put_role_policy(RoleName=name, PolicyName=inline_name, PolicyDocument=json.dumps(inline_doc))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


def deploy_lambda(name, role_arn, handler, source, env):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(source, source.name)
    config = dict(Runtime="python3.12", Role=role_arn, Handler=handler, Timeout=15,
                  MemorySize=128, Environment={"Variables": env})
    for attempt in range(8):
        try:
            lam.create_function(FunctionName=name, Code={"ZipFile": buf.getvalue()}, **config)
            break
        except lam.exceptions.ResourceConflictException:
            lam.update_function_code(FunctionName=name, ZipFile=buf.getvalue())
            lam.get_waiter("function_updated_v2").wait(FunctionName=name)
            lam.update_function_configuration(FunctionName=name, **config)
            break
        except ClientError as e:
            if "cannot be assumed" in str(e) and attempt < 7:
                time.sleep(5)
                continue
            raise
    lam.get_waiter("function_active_v2").wait(FunctionName=name)
    return lam.get_function(FunctionName=name)["Configuration"]["FunctionArn"]


# 1. Interceptor Lambda: may call ApplyGuardrail on ONE guardrail, nothing else.
guardrail_arn = f"arn:aws:bedrock:{REGION}:{account}:guardrail/{state['guardrail_id']}"
icp_role = ensure_role(
    "wardgate-interceptor-role", "lambda.amazonaws.com", "apply-one-guardrail",
    {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["bedrock:ApplyGuardrail"], "Resource": guardrail_arn}]},
    managed="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
icp_arn = deploy_lambda(
    "wardgate-interceptor", icp_role, "gateway_interceptor.lambda_handler",
    ROOT / "interceptor" / "gateway_interceptor.py",
    {"GUARDRAIL_ID": state["guardrail_id"], "GUARDRAIL_VERSION": state["guardrail_version"]})
print("Interceptor Lambda ready")

tools_arn = lam.get_function(FunctionName="wardgate-tools")["Configuration"]["FunctionArn"]

# 2. Gateway service role: may invoke exactly these two functions.
gw_role = ensure_role(
    "wardgate-gateway-role", "bedrock-agentcore.amazonaws.com", "invoke-two-lambdas",
    {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["lambda:InvokeFunction"], "Resource": [tools_arn, icp_arn]}]})
time.sleep(10)  # let IAM propagate

# 3. Gateway with JWT inbound auth and the interceptor on both points.
pool = state["user_pool_id"]
discovery = f"https://cognito-idp.{REGION}.amazonaws.com/{pool}/.well-known/openid-configuration"
gw_args = dict(
    name="wardgate-gateway", roleArn=gw_role, protocolType="MCP",
    authorizerType="CUSTOM_JWT",
    authorizerConfiguration={"customJWTAuthorizer": {
        "discoveryUrl": discovery, "allowedClients": [state["client_id"]]}},
    interceptorConfigurations=[{
        "interceptor": {"lambda": {"arn": icp_arn}},
        "interceptionPoints": ["REQUEST", "RESPONSE"],
        "inputConfiguration": {"passRequestHeaders": True}}],
)
try:
    gw = ctl.create_gateway(**gw_args)
    gid = gw["gatewayId"]
    print("Created gateway", gid)
except ClientError as e:
    if "Conflict" not in str(e) and "already exists" not in str(e):
        raise
    gid = next(g["gatewayId"] for g in ctl.list_gateways()["items"] if g["name"] == "wardgate-gateway")
    print("Gateway exists", gid)

while True:
    info = ctl.get_gateway(gatewayIdentifier=gid)
    if info["status"] == "READY":
        break
    if "FAILED" in info["status"]:
        raise SystemExit(f"Gateway failed: {info.get('statusReasons')}")
    time.sleep(5)

# 4. Target: the tool Lambda, with the three read-only tool schemas.
schema = json.loads((ROOT / "tools" / "tool_schema.json").read_text())
try:
    ctl.create_gateway_target(
        gatewayIdentifier=gid, name="records",
        targetConfiguration={"mcp": {"lambda": {
            "lambdaArn": tools_arn, "toolSchema": {"inlinePayload": schema}}}},
        credentialProviderConfigurations=[{"credentialProviderType": "GATEWAY_IAM_ROLE"}])
    print("Created target 'records'")
except ClientError as e:
    if "Conflict" not in str(e) and "already exists" not in str(e):
        raise
    print("Target exists")

state.update(gateway_id=gid, gateway_arn=info["gatewayArn"], gateway_url=info["gatewayUrl"])
STATE_FILE.write_text(json.dumps(state, indent=2))
print("Gateway ready. MCP URL saved to .wardgate-state.json")
