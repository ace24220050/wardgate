"""Deploy the tool Lambda with a least-privilege IAM role.

Run:  python scripts/02_deploy_tools.py
The role can do exactly two things: write its own logs, and GetItem on the
patients table. No Scan, no Query, no PutItem, no DeleteItem, no export.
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
ROLE_NAME = "wardgate-tools-role"
FUNCTION_NAME = "wardgate-tools"

iam = boto3.client("iam")
lam = boto3.client("lambda", region_name=REGION)
account = boto3.client("sts").get_caller_identity()["Account"]
table_arn = f"arn:aws:dynamodb:{REGION}:{account}:table/wardgate-patients"

trust = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow",
                   "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
read_one_table = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "ReadPatientsByKeyOnly", "Effect": "Allow",
                   "Action": ["dynamodb:GetItem"], "Resource": table_arn}],
}

try:
    iam.create_role(RoleName=ROLE_NAME, AssumeRolePolicyDocument=json.dumps(trust))
    print("Created role", ROLE_NAME)
except iam.exceptions.EntityAlreadyExistsException:
    print("Role exists:", ROLE_NAME)

iam.attach_role_policy(
    RoleName=ROLE_NAME,
    PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
iam.put_role_policy(RoleName=ROLE_NAME, PolicyName="read-patients-getitem-only",
                    PolicyDocument=json.dumps(read_one_table))
role_arn = iam.get_role(RoleName=ROLE_NAME)["Role"]["Arn"]

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(ROOT / "tools" / "handler.py", "handler.py")
code = buf.getvalue()

config = dict(Runtime="python3.12", Role=role_arn, Handler="handler.lambda_handler",
              Timeout=10, MemorySize=128,
              Environment={"Variables": {"PATIENTS_TABLE": "wardgate-patients"}})

for attempt in range(8):  # new IAM roles take a few seconds to become usable
    try:
        lam.create_function(FunctionName=FUNCTION_NAME, Code={"ZipFile": code}, **config)
        print("Created function", FUNCTION_NAME)
        break
    except lam.exceptions.ResourceConflictException:
        lam.update_function_code(FunctionName=FUNCTION_NAME, ZipFile=code)
        lam.get_waiter("function_updated_v2").wait(FunctionName=FUNCTION_NAME)
        lam.update_function_configuration(FunctionName=FUNCTION_NAME, **config)
        print("Updated function", FUNCTION_NAME)
        break
    except ClientError as e:
        if "cannot be assumed" in str(e) and attempt < 7:
            time.sleep(5)
            continue
        raise

lam.get_waiter("function_active_v2").wait(FunctionName=FUNCTION_NAME)
print("Function ARN:", lam.get_function(FunctionName=FUNCTION_NAME)["Configuration"]["FunctionArn"])
print("(Do not paste this ARN publicly, it contains your account ID.)")
