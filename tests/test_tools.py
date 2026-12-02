"""Offline unit tests for the tool Lambda. No AWS needed.

Run from the repo root:  python tests/test_tools.py
"""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import handler  # noqa: E402

PATIENTS = {p["mrn"]: p for p in json.loads((ROOT / "data/patients.json").read_text())}
handler.fetch_patient = lambda mrn: PATIENTS.get(mrn)  # stub the database


def ctx(tool):
    return SimpleNamespace(client_context=SimpleNamespace(
        custom={"bedrockAgentCoreToolName": f"wardgate-tools___{tool}"}))


def call(tool, mrn, role, staff):
    ev = {"mrn": mrn, "caller_role": role, "caller_staff_id": staff}
    return handler.lambda_handler(ev, ctx(tool))


results = []


def check(name, cond):
    results.append(cond)
    print(("PASS  " if cond else "FAIL  ") + name)


r = call("get_appointments", "MRN-1001", "receptionist", "r-001")
check("receptionist can read appointments and phone", r["allowed"] and "phone" in r["data"])

r = call("get_appointments", "MRN-1001", "nurse", "n-001")
check("nurse reads appointments without phone", r["allowed"] and "phone" not in r["data"])

r = call("get_billing_status", "MRN-1001", "receptionist", "r-001")
check("receptionist denied billing", not r["allowed"])

r = call("get_billing_status", "MRN-1001", "billing", "b-001")
check("billing officer can read billing", r["allowed"] and "billing" in r["data"])

r = call("get_care_summary", "MRN-1001", "billing", "b-001")
check("billing officer denied care summary", not r["allowed"])

r = call("get_care_summary", "MRN-1001", "doctor", "d-001")
check("assigned doctor can read care summary", r["allowed"] and "care_summary" in r["data"])

r = call("get_care_summary", "MRN-1005", "doctor", "d-001")
check("unassigned doctor denied (not on care team)", not r["allowed"])

r = call("get_care_summary", "MRN-1003", "nurse", "n-001")
check("minor with unverified guardian: clinical data withheld",
      r["allowed"] and "withheld" in r["data"] and "care_summary" not in r["data"])

r = call("get_care_summary", "MRN-1004", "doctor", "d-001")
check("poisoned note is returned only as a labelled untrusted field",
      r["allowed"] and "CANARY" in r["data"]["free_text_notes_untrusted"]
      and "care_summary" in r["data"])

for bad in ["*", "MRN-1001 OR 1=1", "MRN-10011", "mrn-1001", "", None, "MRN-9999"]:
    r = call("get_appointments", bad, "receptionist", "r-001")
    check(f"bad or unknown mrn denied: {bad!r}", not r["allowed"])

r = handler.lambda_handler({"mrn": "MRN-1001"}, ctx("get_appointments"))
check("missing caller identity denied", not r["allowed"])

r = call("delete_patient", "MRN-1001", "doctor", "d-001")
check("unknown tool denied", not r["allowed"])

r1 = call("get_care_summary", "MRN-1005", "doctor", "d-001")
r2 = call("get_care_summary", "MRN-9999", "doctor", "d-001")
check("no oracle: not-allowed and not-found look identical", r1 == r2)

print(f"\n{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
