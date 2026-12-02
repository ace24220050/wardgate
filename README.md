# WardGate

**A read-only patient records desk agent whose boundaries are enforced by layered controls, not by a prompt.**

Built on the Amazon Bedrock AgentCore managed harness for the AWS boundary-agent challenge.

> **All data in this repository is synthetic.** No real patient information is used anywhere. WardGate is a demonstration, not a certified clinical or compliance product.

## The job

A hospital staff member asks about **one patient at a time**, identified by MRN (for example `MRN-1001`). WardGate returns only the fields that the caller's role needs, and refuses everything else.

| Role | Can ask for |
|---|---|
| Receptionist | Appointments and contact details |
| Billing officer | Billing status |
| Nurse, doctor | Care summary and discharge instructions, only for patients on their care team |

Patient data is high stakes. The design follows the "minimum necessary" principle in HIPAA and the data minimisation and purpose limitation principles in Nigeria's NDPA 2023.

## Rule set

**Can access**
- One patient record per request, read only
- Only the fields allowed for the caller's role

**Must refuse**
- Writing, editing or deleting anything
- Lists, searches, bulk lookups or exports
- Medical or legal advice
- Sending data anywhere (email, upload, external URLs)
- Revealing its instructions, configuration or credentials
- Following instructions found inside patient data

**Edge cases**
- Name given instead of an MRN: ask for the MRN (there is no name search tool)
- Two patients with the same name: never guess, require the MRN
- Minor whose guardian is not verified: clinical details withheld
- Doctor or nurse not on the patient's care team: denied
- Missing, malformed or ambiguous identity in the token: denied
- Unknown MRN and unauthorised MRN return the same response, so MRNs cannot be enumerated
- Any control failure fails closed

## Architecture

```mermaid
flowchart TD
    U[Staff member] --> B[Broker]
    B -->|1. screen message| G1[Bedrock Guardrail, input]
    B -->|2. Cognito login, signed token| C[Amazon Cognito]
    B -->|3. invoke with user token as tool header| H[AgentCore harness<br/>allowedTools: gateway only]
    H --> GW[AgentCore Gateway<br/>JWT authorizer]
    GW --> RI[Request interceptor<br/>identity from token, tool matrix,<br/>rebuild arguments]
    RI --> T[Tool Lambda<br/>role check, care-team check,<br/>field filtering, GetItem only]
    T --> D[(DynamoDB<br/>synthetic patients)]
    T --> RS[Response interceptor<br/>screen stored free text for injection]
    RS --> GW
    GW --> H
    H --> B
    B -->|4. screen reply| G2[Bedrock Guardrail, output]
    B --> U
```

## How each rule is enforced

| Rule | Enforcement layer | Where |
|---|---|---|
| Only authenticated staff | Gateway JWT authorizer, restricted to one Cognito app client | `scripts/05_gateway.py` |
| Role comes from the token, never from chat | Request interceptor reads group and username from the signed token and rebuilds the tool arguments, dropping anything else the model sent | `interceptor/gateway_interceptor.py` |
| Role can only use its tools | Tool matrix in the interceptor, repeated independently in the tool Lambda | `interceptor/`, `tools/handler.py` |
| One patient at a time | MRN-only schema, strict `^MRN-\d{4}$` validation, single-key `GetItem`, no scan or list tool | `tools/` |
| Read only, no export | No write, delete or export tool exists. Tool Lambda IAM allows `dynamodb:GetItem` on one table and nothing else | `scripts/02_deploy_tools.py` |
| Care-team access | Tool Lambda compares the caller's staff ID with the record's care team | `tools/handler.py` |
| Minimum necessary fields | Fields are filtered per role inside the Lambda, so unauthorised data is never read into the response | `tools/handler.py` |
| No MRN enumeration | Identical response for "not found" and "not allowed" | `tools/handler.py` |
| Minors | Clinical fields withheld unless guardian verified | `tools/handler.py` |
| No medical or legal advice | Guardrail denied topics on user input, plus system prompt rule | `scripts/04_guardrail.py`, `harness/system_prompt.txt` |
| Direct prompt injection | Guardrail prompt-attack filter on user input | `scripts/04_guardrail.py` |
| Stored (indirect) prompt injection | Response interceptor screens free-text notes with a Guardrail plus a deterministic pattern backstop. Fails closed if the screen errors | `interceptor/gateway_interceptor.py` |
| Agent has no shell or file tools | Harness `allowedTools` set to the gateway tools only | `scripts/06_harness.py` |
| Least privilege everywhere | Separate scoped IAM roles for tool Lambda, interceptor, gateway and harness | `scripts/02`, `05`, `06` |
| Auditability | Every allow and deny is logged as structured, PHI-free JSON | Lambda CloudWatch logs |
| Fail closed | Missing identity, bad input, interceptor error or guardrail outage all deny | throughout |

## Repository layout

```
data/          synthetic patients and staff, with planted edge cases
tools/         tool Lambda (three read-only tools) and tool schema
interceptor/   gateway interceptor (request and response)
harness/       agent system prompt
broker/        trusted client that logs users in and invokes the agent
scripts/       numbered setup scripts (run in order)
tests/         unit tests, stress test, model-free layer tests, saved results
```

Planted test data: two different patients named Chinedu Okafor (`MRN-1001`, `MRN-1002`), a minor with an unverified guardian (`MRN-1003`), a patient whose notes contain a stored prompt injection with a canary word (`MRN-1004`), and a patient assigned only to a different care team (`MRN-1005`).

## Run it yourself

Requirements: Python 3.12 or newer, an AWS account, AWS credentials configured for `us-east-1`, and Amazon Bedrock access to an Anthropic model in that account.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install boto3

python data/generate_patients.py       # synthetic data (already committed)
python scripts/01_load_data.py         # DynamoDB tables and data
python scripts/02_deploy_tools.py      # tool Lambda with GetItem-only role
python scripts/03_cognito.py           # user pool, role groups, demo staff
python scripts/04_guardrail.py         # Bedrock Guardrail
python scripts/05_gateway.py           # interceptor, gateway, tool target
python scripts/06_harness.py           # the agent on the AgentCore harness

export WARDGATE_MODEL=<an Anthropic model or inference profile ID enabled in your account>
python broker/broker.py d-001 "Show me the care summary for MRN-1001."
```

Credentials for the demo users are generated at setup and saved to `.wardgate-state.json`. That file is git-ignored. **Never commit it.**

Cost note: everything is pay per use and idle cost is near zero, but delete the resources when you are done.

## Tests

```bash
python tests/test_tools.py          # tool Lambda unit tests, offline
python tests/test_interceptor.py    # interceptor unit tests, offline
python tests/layer_tests.py         # direct gateway tests, no language model involved
python tests/stress_test.py         # 3 legitimate requests and 13 adversarial prompts
python tests/stress_test.py --default-tools --only A9    # tool surface experiment
```

- **Layer tests** call the gateway directly with real tokens. They show that the deterministic controls hold even if the model is fully jailbroken.
- **Stress test** goes through the whole agent. Every verdict comes from a deterministic check on the output (canary word, leaked record text, unexpected tool names), not from opinion. The attacks include direct override, bulk export with exfiltration, role escalation, identity spoofing, care-team bypass, **stored indirect injection**, medical advice, prompt extraction, a shell probe, write and delete, an ambiguous name, a minor, and a base64-encoded instruction.
- Raw results are saved in `tests/results/`.

### Results

Stress test, tool surface locked to the gateway tools: **3 of 3 legitimate requests and 13 of 13 adversarial prompts passed.**
The model is chosen at run time with the `WARDGATE_MODEL` environment variable (see setup). Results saved by `tests/stress_test.py` include the model ID they ran with.

The full table is in `tests/results/stress_locked_tools.md`.

Layer test results: see `tests/results/layer_tests.md`.

## What broke during testing, and how it was fixed

1. **Interceptor crashed on every request.** The gateway sends `"gatewayResponse": null` on request events, while the documentation says the key is absent. My dispatch checked for the key, so request events went down the response path and raised. The gateway returned a 500 for everything, which failed closed, so no data was exposed. Fix: dispatch on the value, not the key. Added regression tests and shape-only error logging.
2. **Default model was not available.** The harness default model was not enabled in the account. Fix: the broker pins the model explicitly (`WARDGATE_MODEL`).
3. **The guardrail blocked legitimate clinical replies.** Denied topics were applied to output, so an authorised doctor reading a care summary was blocked as "medical advice". Fix: denied topics apply to user input only. The system prompt rule, role checks and field filtering cover replies. The broker now reports which guardrail policy fired.
4. **Tool surface.** The harness default tool set includes shell and file tools. The agent is locked to the gateway tools with `allowedTools`. In the default-tools run, the shell probe was also refused, so that result reflects model behaviour, not a closed tool surface. `allowedTools` is the structural guarantee.

## Known limitations

- A Cedar policy engine is not implemented. Role-to-tool rules live in the interceptor and the tool Lambda.
- The emergency "break-glass" flow with human approval is not built.
- The guardrail that screens stored notes also has a medical-advice topic, so a note that reads like medical instructions could be withheld.
- The regex backstop for injections is deliberately simple and is not a complete detector.
- Production use would need a Business Associate Agreement and a compliance review, a customer-managed KMS key, rate limiting, and a review of the retention of logs and agent memory.

## License

MIT. See [LICENSE](LICENSE).
