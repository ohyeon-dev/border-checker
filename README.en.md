# Border Checker

[한국어 README](README.md) · [Security design and threat model (Korean)](docs/SECURITY.md) · [Verification results (Korean)](docs/VERIFICATION.md)

Border Checker is a full-stack decision-support application for cross-border
data transfer and data sovereignty review. It combines discovered technical
metadata with manual policy context, evaluates GDPR, Saudi PDPL, Korea PIPA,
Brazil LGPD, and Taiwan PDPA rule packs, and returns only qualitative decisions
with explainable actions and legal basis references.

This project is intentionally positioned as an internal compliance support tool.
It does not replace legal advice.

## At a Glance

All figures can be recomputed from the repository; see `docs/VERIFICATION.md`.

| Item | Value | How it is counted |
|---|---|---|
| Policy packs | 5 | GDPR, Saudi PDPL, Korea PIPA, Brazil LGPD, Taiwan PDPA |
| Rules | 157 | 30 + 27 + 34 + 32 + 34 |
| Rule decisions | deny 30, manual_review 55, condition_allow 60, allow 12 | `decision` of every rule |
| API endpoints | 24 | routes under `/api/v1`, including login and the audit log |
| Automated tests | 270 (1,220 sub-cases), 91% line coverage of `backend/app` | `pytest`, `coverage` |
| Browser tests | 8 (Playwright) | real backend and production build, from login and scenario setup to result, `frontend/e2e/` |
| Executable scenarios | 27, all passing | every pack covers all four decisions |
| Per-rule trigger cases | 157 / 157 | each rule fires end to end after changing 0-3 answers of an allow scenario |
| Rule condition consistency | 157 / 157 | search for an input that satisfies each rule condition |
| Randomised inputs | 10,000 evaluations, 0 invariant violations | `scripts/fuzz_evaluate.py`, 156 of 157 rules fired |
| Evaluation time | about 0.38 ms median | `scripts/benchmark.py` on a development PC, HTTP excluded |

## What It Does

- Keeps the result of each S3 bucket check on the server and returns a
  `cloud_evidence_id`; an evaluation that carries the id uses the facts the
  server read itself, and request values cannot override them
- `POST /api/v1/report` re-evaluates the inputs and returns a printable HTML
  report (save as PDF from the browser print dialog)

- Merges cloud or discovered technical metadata with business and policy inputs
- Evaluates multi-jurisdiction policy packs with rule precedence only
- Returns one normalized decision grade:
  - `deny`
  - `manual_review`
  - `condition_allow`
  - `allow`
- Preserves triggered-rule rationale, legal basis references, required actions,
  next steps, and review hints
- Provides a Korean-language Next.js UI connected to the real FastAPI backend
- Provides a guided step-by-step input workflow with pack-specific questions and persisted values

## Architecture

- `backend/`
  - FastAPI API layer
  - merge, evaluate, packs, and demo-sample endpoints
  - rule evaluation engine with triggered-rule trace output
  - multi-pack policy directories under `policy_packs/`
- `frontend/`
  - Next.js App Router UI
  - real fetch integration to backend APIs
  - pack selector, guided step wizard, merge preview, decision result, and explainability panels
- `backend/sample_inputs/`
  - reference inputs for backend testing and policy-pack maintenance

## Decision Model

Scoring is removed from the product.

Final decisions are resolved by strict rule precedence only:

`deny > manual_review > condition_allow > allow`

If multiple rules trigger, the strictest decision wins while all triggered
rules, actions, and references remain visible in the response.

## Main API Endpoints

- `GET /api/v1/packs`
  - lists supported pack summaries
- `GET /api/v1/packs/{pack_id}/detail`
  - returns pack metadata used by the frontend
- `POST /api/v1/merge`
  - merges custom technical and policy inputs
- `POST /api/v1/evaluate`
  - runs the qualitative policy evaluation
- `POST /api/v1/cloud-discovery/aws`
  - collects or normalizes AWS S3 technical facts into `normalized_cloud_data`
- `POST /api/v1/cloud-discovery/azure`
  - collects or normalizes Azure Storage Account technical facts into `normalized_cloud_data`
- `POST /api/v1/cloud-discovery/normalize`
  - converts supplied mock/sample cloud discovery JSON into normalized technical inputs
- `GET /api/v1/samples/demo`
  - returns backend demo scenarios for API testing or pack validation

## Cloud Discovery

Cloud discovery is an input-assist layer, not legal automation. It only fills
technical facts that can be observed or inferred from cloud configuration, such
as:

- `current_region`
- `encryption_at_rest`
- `encryption_at_rest_effective`
- `bucket_default_encryption_configured`
- `kms_encryption_configured`
- `encryption_source`
- `encryption_in_transit`
- `access_control_in_place`
- `contains_sensitive_data`
- `data_type`
- `uses_processor`

Values that require legal or privacy judgment remain manual or unknown, including
lawful basis, notices, risk assessments, transfer exceptions, DPA existence,
DPO/legal review, and similar confirmations.

Mock/sample mode works without cloud SDKs:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/cloud-discovery/aws ^
  -H "Content-Type: application/json" ^
  -d "{\"resource_type\":\"s3_bucket\",\"resource_id\":\"customer-records-prod\",\"mode\":\"mock\",\"sample_discovery\":{\"region\":\"ap-northeast-2\",\"encryption\":{\"default_sse_enabled\":true}}}"
```

For the normalize endpoint, wrap the raw sample like this:

```json
{
  "provider": "aws",
  "resource_type": "s3_bucket",
  "resource_id": "customer-records-prod",
  "raw_discovery": {
    "region": "ap-northeast-2",
    "encryption": { "default_sse_enabled": true }
  }
}
```

Live mode on `/cloud-discovery/aws` and `/cloud-discovery/azure` reads the
resource with the backend's own cloud credentials. Any logged-in user could
then read every resource those credentials reach, so it is disabled by
default and returns 403 unless
`BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY=true` is set. The browser sends
only resource identifiers such as an S3 bucket name or Azure Storage Account
name; cloud credentials stay on the backend/server side.

- AWS: install `boto3`, then set `AWS_PROFILE` and/or `AWS_REGION` on the backend
- Azure: install `azure-identity` and `azure-mgmt-storage`, then set
  `AZURE_SUBSCRIPTION_ID`, `AZURE_RESOURCE_GROUP`, and Azure service principal
  environment variables on the backend

Do not place access keys, secret keys, or tokens in frontend code or browser
storage. Use `backend/.env.example` as a template and keep real credentials in
local/server environment variables.

## AWS Online Integration - Web-Based Flow

For production-oriented browser-based onboarding, users do not run AWS CLI
commands and do not paste AWS access keys into the frontend. The recommended
path is IAM Role + ExternalId.

1. Enter the S3 bucket name, tick `권장 설정 적용 권한도 부여` if you want to
   apply recommended settings later, then click `AWS 연결 시작`.
2. Border Checker generates a `connection_id` and random per-connection
   `external_id`.
3. Click the AWS Console CloudFormation Quick Create link. `DemoBucketArn`,
   `ExternalId` and `EnableRemediation` are pre-filled.
4. Create the stack. The template creates a stack-scoped `BorderCheckerRole-*`
   with an `sts:ExternalId` trust condition.
5. Paste the CloudFormation output `RoleArn` back into Border Checker.
6. Click `연결 확인`; the backend tests `sts:AssumeRole`.
7. Click `버킷 검사`.
8. Click `권장 설정 적용`, tick the items you want in the preview, then click
   `선택한 설정 적용`:
   - Default encryption: AES256 only when none is configured; an existing
     SSE-KMS configuration is kept.
   - HTTPS-only bucket policy: a deny statement is appended to the existing
     policy (skipped if one already exists).
   - Public Access Block 4 settings
   - S3 tags for `data_type`, `contains_sensitive_data`, `uses_processor`,
     merged into the existing tags.
   - If the current policy, tags or encryption cannot be read (permissions,
     throttling), nothing is overwritten and the apply step stops.
9. Checked technical facts are copied into the policy evaluation input
   automatically after inspection. Legal judgment fields remain manual.

Backend environment variables:

```bash
BORDER_CHECKER_AWS_PRINCIPAL_ARN=arn:aws:iam::<backend-account-id>:role/<backend-role>
BORDER_CHECKER_AWS_CFN_TEMPLATE_URL=https://.../aws_border_checker_role.yaml
AWS_REGION=ap-northeast-2
AWS_PROFILE=optional-local-profile
```

The CloudFormation template is stored at:

```bash
backend/app/cloud_templates/aws_border_checker_role.yaml
```

The template grants S3 read permissions needed for inspection and, only when
`EnableRemediation=true`, S3 write permissions needed to apply recommended
settings. `EnableRemediation` defaults to `false`, and `s3:CreateBucket` is
intentionally excluded. With `EnableRemediation=false` the apply step fails
with an access-denied error.

The frontend environment example lives at `frontend/.env.local.example`.

## AWS Online Integration - Simple Access Key Flow

The simple Access Key flow is for local development, class demos, and fast
testing only. Users can enter an
AWS Access Key ID, Secret Access Key, Region, and S3 Bucket Name directly in the
web UI, then run the S3 configuration check without installing or running AWS
CLI.

Security notes:

- The entered keys are not saved to the database.
- The entered keys are not saved to frontend `localStorage`, `sessionStorage`,
  cookies, or any other browser storage.
- The backend uses the keys only in memory for the current request.
- Do not log request bodies for these endpoints.
- Production use should use the IAM Role + STS AssumeRole flow instead.

Read-only check permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketLocation",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketTagging",
        "s3:GetBucketPolicy",
        "s3:GetBucketPublicAccessBlock"
      ],
      "Resource": "*"
    }
  ]
}
```

Permissions for selected recommended settings:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketLocation",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketTagging",
        "s3:GetBucketPolicy",
        "s3:GetBucketPublicAccessBlock",
        "s3:PutEncryptionConfiguration",
        "s3:PutBucketTagging",
        "s3:PutBucketPolicy",
        "s3:PutBucketPublicAccessBlock"
      ],
      "Resource": "*"
    }
  ]
}
```

## Run Locally

### 1. Backend

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install boto3          # only needed for the AWS integration
python scripts/manage_users.py add demo   # create a login (asks for a 10+ character password)
uvicorn app.main:app --reload
```

Every API route except `POST /api/v1/auth/login` needs a login. Passwords are
stored as scrypt hashes; the server returns a signed token (8 hours by default)
that the frontend sends in the `Authorization` header. Set
`BORDER_CHECKER_AUTH_SECRET` (32+ characters) so logins survive a restart.
AWS connections and stored bucket checks belong to the user who created them;
other users get the same answer as for a missing one.

Logins, evaluations, reports, AWS connections and bucket checks/changes are
written to a hash-chained audit log (`backend/data/audit_log.jsonl`): who, when,
client IP and outcome, never passwords, tokens or AWS keys. Users see their own
entries in the UI (`GET /api/v1/audit-logs`); `python scripts/audit_log.py show`
prints all of them and `python scripts/audit_log.py verify` detects edited,
deleted or reordered entries.

Copy `backend/.env.example` to `backend/.env` to configure the backend; the
file is loaded at startup. `BORDER_CHECKER_CORS_ORIGINS` lists the browser
origins allowed to call the API (localhost only by default).

Backend default URL:

```bash
http://127.0.0.1:8000
```

### 2. Frontend

```bash
cd frontend
npm ci
npm run dev
```

Frontend default URL:

```bash
http://127.0.0.1:3000
```

Optional environment variable:

```bash
NEXT_PUBLIC_API_BASE_URL=http://127.0.0.1:8000
```

## Demo Flow

1. Open the frontend
2. Choose the legal pack, then answer the step-by-step guided questions
3. Click the merge preview button to inspect the merged input
4. Click the evaluation button
5. Review the final decision, triggered rules, legal basis, and next steps

## Sample Scenarios Included

- Korea adequacy path: expected `allow`
- US transfer with SCC path and missing documentation: expected `condition_allow`
- Sensitive-data transfer with incomplete evidence: expected `manual_review`
- Third-country transfer with no valid mechanism: expected `deny`

Other pack metadata also includes sample scenario definitions for internal
validation, but the main site uses direct user input rather than a sample-loader
flow.

## Policy Pack Files

- GDPR pack:
  - `backend/policy_packs/gdpr/gdpr_pack_v3.json`
  - `backend/policy_packs/gdpr/input_schema_v2.json`
- Saudi PDPL pack:
  - `backend/policy_packs/saudi_pdpl/saudi_pdpl_pack_v1.json`
  - `backend/policy_packs/saudi_pdpl/input_schema_v1.json`
- Korea PIPA pack:
  - `backend/policy_packs/korea_pipa/pipa_pack_v1.json`
  - `backend/policy_packs/korea_pipa/input_schema_v1.json`
- Brazil LGPD pack:
  - `backend/policy_packs/lgpd/lgpd_pack_v1.json`
  - `backend/policy_packs/lgpd/input_schema_v1.json`
- Taiwan PDPA pack:
  - `backend/policy_packs/taiwan_pdpa/taiwan_pack_v1.json`
  - `backend/policy_packs/taiwan_pdpa/input_schema_v1.json`

Each pack folder also has a `manifest.json`; every folder that has one is
registered automatically. Everything jurisdiction-specific is data in the pack:
rules (`rules`), derived facts as small JSON expressions (`derivations` in the
input schema), the explanation's transfer wording (`transfer_wording`), the
reviewer checklist (`reviewer_checklist`), field labels (`field_labels`) and
cloud field aliases (`cloud_fact_aliases`).

A new jurisdiction therefore needs no code change: add a folder with the three
JSON files (see `docs/ADDING_A_PACK.md`, in Korean, and the fictional test pack
in `backend/tests/fixtures/example_pack/`). List its countries under
`countries` in `manifest.json` and the UI picks the pack for those regions. A
pack without hand-written questions gets questions generated from its input
schema (`GET /api/v1/packs/{pack_id}/form`); they are plainer than the
hand-written ones in `frontend/app/guided-pack-config.ts`, which the five
original packs keep using.

Then run `python scripts/pack_report.py` in `backend/`. It reports rules that
use fields missing from the input schema, duplicate rule ids and rules that can
never fire.

## Verification

Backend:

```bash
cd backend
pip install -r requirements-dev.txt
python -m unittest discover -s tests      # 270 tests
python scripts/pack_report.py             # rule statistics, pack lint, scenarios
python scripts/fuzz_evaluate.py           # 10,000 random inputs
python scripts/unknown_sensitivity.py     # answers that do not affect the result
python scripts/benchmark.py               # time per evaluation
```

Frontend:

```bash
cd frontend
npm run lint
npm run build
npm run test:e2e    # browser tests (builds first)
```

Playwright starts the backend and the frontend itself. Ports 3000 and 8000 must be free, and
`python` must have the backend packages installed (set `E2E_PYTHON` to a virtualenv's python).
Run `npx playwright install chromium` once, or set `PLAYWRIGHT_CHANNEL=msedge` to use an installed Edge.

`.github/workflows/ci.yml` runs the same checks, including the browser tests, on every push.

## Limitations

- This tool is a policy-based decision-support aid, not a legal advice engine
- Login and an audit log exist, but there are no roles (admin/regular); accounts are managed from the command line
- AWS and Azure integrations are tested against SDK fakes only, not real accounts
- Known inconsistencies are listed under "알려진 문제" in `docs/VERIFICATION.md`
- Unknown or incomplete facts may correctly produce `manual_review`
- The policy packs are operational and demo-ready, but not a substitute for
  case-specific legal review

## Disclaimer

This tool is a policy-based decision-support aid and does not replace formal
legal review, DPO review, or legal counsel where interpretation is uncertain.
