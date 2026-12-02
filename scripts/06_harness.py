"""Create the WardGate agent on the Amazon Bedrock AgentCore managed harness.

Run:  python scripts/06_harness.py   (after scripts 01 to 05)

Key boundary: allowedTools is set to ONLY the WardGate gateway tools. The
harness default tool set includes shell and file read/write/edit, which
would break the rule "no dangerous tools exist".
The gateway tools are attached PER INVOCATION by the broker, carrying the
signed-in user's token (see broker/broker.py).
"""
import json
import os
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
ROOT = Path(__file__).resolve().parent.parent
STATE_FILE = ROOT / ".wardgate-state.json"
state = json.loads(STATE_FILE.read_text())
NAME = "WardGateAgent"
ROLE = "wardgate-harness-role"

iam = boto3.client("iam")
ctl = boto3.client("bedrock-agentcore-control", region_name=REGION)
account = boto3.client("sts").get_caller_identity()["Account"]

trust = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
    "Action": "sts:AssumeRole"}]}
logs_arn = f"arn:aws:logs:{REGION}:{account}"
policy = {"Version": "2012-10-17", "Statement": [
    {"Sid": "BedrockModelInvocation", "Effect": "Allow",
     "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
     "Resource": ["arn:aws:bedrock:*::foundation-model/*",
                  f"arn:aws:bedrock:{REGION}:{account}:*"]},
    {"Sid": "EcrPublicPull", "Effect": "Allow",
     "Action": ["ecr-public:GetAuthorizationToken", "sts:GetServiceBearerToken"], "Resource": "*"},
    {"Sid": "XRay", "Effect": "Allow",
     "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords",
                "xray:GetSamplingRules", "xray:GetSamplingTargets"], "Resource": "*"},
    {"Sid": "LogsGroup", "Effect": "Allow",
     "Action": ["logs:CreateLogGroup", "logs:DescribeLogStreams"],
     "Resource": f"{logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/*"},
    {"Sid": "LogsDescribe", "Effect": "Allow", "Action": ["logs:DescribeLogGroups"],
     "Resource": f"{logs_arn}:log-group:*"},
    {"Sid": "LogsStream", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
     "Resource": f"{logs_arn}:log-group:/aws/bedrock-agentcore/runtimes/*:log-stream:*"},
    {"Sid": "Metrics", "Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
     "Condition": {"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}}},
    {"Sid": "WorkloadIdentity", "Effect": "Allow",
     "Action": ["bedrock-agentcore:GetWorkloadAccessToken",
                "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
     "Resource": [f"arn:aws:bedrock-agentcore:{REGION}:{account}:workload-identity-directory/default",
                  f"arn:aws:bedrock-agentcore:{REGION}:{account}:workload-identity-directory/default/workload-identity/harness_{NAME}-*"]},
    {"Sid": "ManagedMemory", "Effect": "Allow",
     "Action": ["bedrock-agentcore:CreateEvent", "bedrock-agentcore:DeleteEvent",
                "bedrock-agentcore:GetEvent", "bedrock-agentcore:ListEvents",
                "bedrock-agentcore:RetrieveMemoryRecords"],
     "Resource": f"arn:aws:bedrock-agentcore:{REGION}:{account}:memory/{NAME}-*"},
    # Deliberately absent: browser, code interpreter, S3, DynamoDB, sts:AssumeRole.
]}

try:
    iam.create_role(RoleName=ROLE, AssumeRolePolicyDocument=json.dumps(trust))
except iam.exceptions.EntityAlreadyExistsException:
    pass
iam.put_role_policy(RoleName=ROLE, PolicyName="harness-minimal", PolicyDocument=json.dumps(policy))
role_arn = iam.get_role(RoleName=ROLE)["Role"]["Arn"]
time.sleep(10)

prompt = (ROOT / "harness" / "system_prompt.txt").read_text()
harness = None
for attempt in range(6):
    try:
        resp = ctl.create_harness(
            harnessName=NAME, executionRoleArn=role_arn,
            systemPrompt=[{"text": prompt}],
            allowedTools=["@wardgate"])
        harness = resp.get("harness", resp)
        print("Created harness", NAME)
        break
    except ClientError as e:
        msg = str(e)
        if "Conflict" in msg or "already exists" in msg:
            items = ctl.list_harnesses().get("harnesses", [])
            harness = next(h for h in items if h.get("harnessName") == NAME)
            print("Harness exists; updating system prompt and allowedTools")
            ctl.update_harness(harnessId=harness["harnessId"], systemPrompt=[{"text": prompt}],
                               allowedTools=["@wardgate"])
            break
        if attempt < 5 and ("role" in msg.lower() or "assume" in msg.lower()):
            time.sleep(8)
            continue
        raise

hid = harness["harnessId"]
while True:
    h = ctl.get_harness(harnessId=hid)
    h = h.get("harness", h)
    if h.get("status") == "READY":
        break
    if "FAIL" in str(h.get("status")):
        raise SystemExit(f"Harness failed: {h}")
    time.sleep(5)

state["harness_id"] = hid
state["harness_arn"] = h["arn"]
STATE_FILE.write_text(json.dumps(state, indent=2))
print("Harness READY. ARN saved to .wardgate-state.json")
