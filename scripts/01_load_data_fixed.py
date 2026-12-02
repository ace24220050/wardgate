"""Create the two DynamoDB tables and load the synthetic data.

Run:  python scripts/01_load_data.py
Needs AWS credentials configured (aws configure) for us-east-1.
"""
import json
import os
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = os.environ.get("AWS_REGION", "us-east-1")
DATA = Path(__file__).resolve().parent.parent / "data"
ddb = boto3.client("dynamodb", region_name=REGION)
res = boto3.resource("dynamodb", region_name=REGION)


def ensure_table(name, key):
    try:
        ddb.create_table(
            TableName=name,
            KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            # DynamoDB encrypts data at rest by default using an AWS-owned key.
            # Do not specify a customer-managed KMS key here.
        )
        print(f"Creating {name} ...")
    except ClientError as e:
        if e.response["Error"]["Code"] != "ResourceInUseException":
            raise
        print(f"{name} already exists")
    ddb.get_waiter("table_exists").wait(TableName=name)
    print(f"{name} is ACTIVE")


def load(name, filename):
    items = json.loads((DATA / filename).read_text())
    table = res.Table(name)
    with table.batch_writer() as batch:
        for item in items:
            batch.put_item(Item=item)
    print(f"Loaded {len(items)} items into {name}")


if __name__ == "__main__":
    ensure_table("wardgate-patients", "mrn")
    ensure_table("wardgate-staff", "staff_id")
    load("wardgate-patients", "patients.json")
    load("wardgate-staff", "staff.json")
