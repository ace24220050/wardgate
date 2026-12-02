"""Create the Cognito user pool, app client, role groups and demo staff users.

Run:  python scripts/03_cognito.py
Usernames ARE the staff IDs (r-001, d-001 ...). The gateway interceptor reads
the username and the group from the signed access token, so identity never
depends on what a user types in chat.
Passwords are random and saved to .wardgate-state.json (git-ignored).
"""
import json
import os
import secrets
import string
from pathlib import Path

import boto3

REGION = os.environ.get("AWS_REGION", "us-east-1")
ROOT = Path(__file__).resolve().parent.parent
STATE = ROOT / ".wardgate-state.json"
ROLES = ["receptionist", "billing", "nurse", "doctor"]

idp = boto3.client("cognito-idp", region_name=REGION)
state = json.loads(STATE.read_text()) if STATE.exists() else {}
staff = json.loads((ROOT / "data" / "staff.json").read_text())


def new_password():
    pool = string.ascii_letters + string.digits
    core = [secrets.choice(string.ascii_uppercase), secrets.choice(string.ascii_lowercase),
            secrets.choice(string.digits), secrets.choice("!#$%^&*")]
    core += [secrets.choice(pool) for _ in range(12)]
    secrets.SystemRandom().shuffle(core)
    return "".join(core)


if "user_pool_id" not in state:
    pool = idp.create_user_pool(
        PoolName="wardgate-staff",
        Policies={"PasswordPolicy": {"MinimumLength": 12, "RequireUppercase": True,
                                     "RequireLowercase": True, "RequireNumbers": True,
                                     "RequireSymbols": True}},
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
    )
    state["user_pool_id"] = pool["UserPool"]["Id"]
    client = idp.create_user_pool_client(
        UserPoolId=state["user_pool_id"], ClientName="wardgate-cli", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        AccessTokenValidity=60, TokenValidityUnits={"AccessToken": "minutes"},
    )
    state["client_id"] = client["UserPoolClient"]["ClientId"]
    state["users"] = {}
    STATE.write_text(json.dumps(state, indent=2))
    print("Created user pool and client")

pid = state["user_pool_id"]
for role in ROLES:
    try:
        idp.create_group(GroupName=role, UserPoolId=pid)
    except idp.exceptions.GroupExistsException:
        pass

for s in staff:
    sid = s["staff_id"]
    if sid not in state["users"]:
        pw = new_password()
        try:
            idp.admin_create_user(UserPoolId=pid, Username=sid, MessageAction="SUPPRESS",
                                  TemporaryPassword=pw)
        except idp.exceptions.UsernameExistsException:
            pass
        idp.admin_set_user_password(UserPoolId=pid, Username=sid, Password=pw, Permanent=True)
        state["users"][sid] = {"password": pw, "role": s["role"]}
    idp.admin_add_user_to_group(UserPoolId=pid, Username=sid, GroupName=s["role"])

STATE.write_text(json.dumps(state, indent=2))
print(f"Pool {pid}: {len(staff)} users ready. Credentials saved to .wardgate-state.json")
