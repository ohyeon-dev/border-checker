# Border Checker

[English README](README.en.md) · [보안 설계와 위협 모델](docs/SECURITY.md) · [검증 결과와 수치 근거](docs/VERIFICATION.md)

개인정보를 다른 나라로 옮겨도 되는지를, **클라우드 설정에서 확인한 사실**과 **사람이 답한 법적 맥락**을 합쳐서 규칙으로 판단해 주는 의사결정 지원 도구입니다.

예를 들어 "한국 리전 S3 버킷의 고객 데이터를 미국 리전으로 옮긴다"는 상황을 입력하면, 한국 개인정보 보호법(PIPA) 규칙을 평가해서 `deny / manual_review / condition_allow / allow` 중 하나와 그 이유, 근거 조문, 해야 할 조치를 돌려줍니다. 도착지가 다른 지원 법제(예: 사우디)에 해당하면 수신국 법제도 함께 평가합니다.

> 이 도구는 내부 컴플라이언스 검토를 돕는 용도이며, 법률 자문이나 변호사 검토를 대체하지 않습니다.

- **기간**: 2026.03 ~ 2026.06 (3인 팀 졸업작품), 2026.11 개인 개선
- **내 역할(권오현)**: GDPR과 한국 개인정보 보호법 조사, 판정 규칙 작성과 테스트 분담, 2026년 11월 개선
- **2026년 11월에 바뀐 것**: 읽지 못한 S3 정책을 덮어쓰던 문제 수정, 모르는 값은 허용하지 않는 규칙 보강, 로그인과 감사 로그 추가, 테스트 33개 → 270개. 자세한 내용은 [변경 기록](CHANGELOG.md)에 있습니다.

---

## 실행 화면

서울 리전의 고객 데이터를 미국 리전으로 옮기는 상황을 넣어 본 예시입니다. 로컬에서 실행했고, AWS는 연결하지 않았습니다.

**1. 이전 상황 입력**: 출발 리전을 고르면 적용할 법제(한국 개인정보 보호법)를 자동으로 정합니다.

![이전 상황 입력 화면](docs/images/01-scenario.png)

**2. 단계별 질문**: 모르는 항목은 "잘 모르겠음"으로 답할 수 있습니다.

![국외이전과 보호조치 질문 화면](docs/images/02-questions.png)

**3. 평가 결과**: 이 예시는 확인 질문에 모두 "잘 모르겠음"으로 답했습니다. 이전 근거가 확인되지 않아 "승인 불가"가 나오고, 이유와 먼저 해야 할 조치를 함께 보여 줍니다.

![승인 불가 평가 결과 화면](docs/images/03-result.png)

---

## 왜 만들었나

- 국외 이전 요건(이전 근거, 동의, 보호조치, 수신국 요건)은 나라마다 다르고, 실무 검토는 문서와 사람 손에 의존합니다.
- 클라우드 보안 도구는 암호화나 공개 차단 같은 기술 사실은 알려 주지만, 그 사실을 "이전해도 되는가"라는 법적 질문과 연결해 주지는 않습니다.
- Border Checker는 법 요건을 **정책 팩(JSON 규칙 묶음)** 으로 옮겨 두고, 클라우드에서 읽은 사실을 그 규칙의 입력값으로 넣어 두 영역을 잇습니다.

---

## 한눈에 보는 수치

아래 수치는 모두 저장소 안의 파일에서 다시 계산할 수 있습니다. 계산 방법과 실행 명령은 [docs/VERIFICATION.md](docs/VERIFICATION.md)에 있습니다.

| 항목 | 값 | 어떻게 셌는지 |
|---|---|---|
| 지원 법제(정책 팩) | 5개 | GDPR, Saudi PDPL, Korea PIPA, Brazil LGPD, Taiwan PDPA (`policy_packs/*/manifest.json`) |
| 규칙 수 | 157개 | 팩별 `rules` 길이 합: 30 + 27 + 34 + 32 + 34 |
| 규칙의 판단 등급 분포 | deny 30 · manual_review 55 · condition_allow 60 · allow 12 | 규칙의 `decision` 값 집계. allow는 157개 중 12개(7.6%) |
| 입력 항목 | 팩당 37~45개 (중복 제외 141개) | 입력 스키마의 auto / semi_auto / manual 필드 수 |
| API 엔드포인트 | 24개 | `/api/v1` 아래 라우트 수 (로그인 2개, 감사 로그 1개 포함) |
| 자동 테스트 | 270개 (하위 케이스 1,220개) | `python -m pytest -q tests` 출력 |
| 화면 자동 테스트 | 8개 (Playwright) | 실제 백엔드와 운영 빌드 화면으로 로그인, 시나리오 선택부터 결과까지 진행. `frontend/e2e/` |
| 테스트 커버리지 | 91% | `coverage` 로 `backend/app` 라인 기준 측정 |
| 실행 가능한 시나리오 | 27개, 전부 통과 | GDPR 4개 + 나머지 4개 팩 23개. 5개 팩 모두 4가지 등급을 하나 이상 포함 |
| 규칙별 발동 케이스 | 157 / 157 | 규칙마다 "허용 시나리오에서 답을 0~3개 바꾸면 이 규칙이 발동한다"는 케이스를 실제 평가 경로로 확인 |
| 규칙 조건 모순 검사 | 157 / 157 | 규칙 조건마다 그 조건을 참으로 만드는 입력이 존재하는지 탐색 |
| 무작위 입력 검사 | 10,000건 중 위반 0건 | 팩당 2,000건의 무작위 입력으로 엔진 불변식 확인. 157개 중 156개 규칙이 발동 |
| 평가 1건 처리 시간 | 중앙값 약 0.38ms | 개발 PC에서 `scripts/benchmark.py` 로 측정. HTTP 구간 제외. 2026-11-18 팩 데이터화 이후 같은 PC 비교로 약 5~8% 느려짐(VERIFICATION 8장) |
| 법제 추가 | JSON 파일 3개 | Python과 화면 코드 수정 없이 새 법제 평가. 전용 질문이 없는 팩은 입력 스키마에서 질문을 자동 생성. 가상 6번째 팩으로 테스트([docs/ADDING_A_PACK.md](docs/ADDING_A_PACK.md)) |

참고로 무작위 입력 10,000건에서 `allow` 는 한 번도 나오지 않았습니다. 필요한 조건이 모두 확인되어야만 허용이 나오도록 만든 보수적인 설계의 결과입니다.

---

## 동작 흐름

```mermaid
flowchart LR
    U[사용자 답변<br/>이전 근거, 동의, 계약 등] --> M
    C[클라우드 사실<br/>리전, 암호화, HTTPS 강제,<br/>공개 차단, 태그] --> N[정규화<br/>11개 공통 필드]
    N --> M[병합 + 타입 검증]
    M --> D[파생 필드 계산<br/>대상 국가, 국외 이전 여부,<br/>이전 근거 보유 여부 등]
    D --> E[규칙 평가<br/>팩의 모든 규칙을 조건 검사]
    P[(정책 팩 JSON<br/>5개 법제, 157개 규칙)] --> E
    E --> R[가장 엄격한 등급 선택]
    R --> O[결과<br/>등급, 발동 규칙, 근거 조문,<br/>필요 조치, 검토 체크리스트]
```

1. **입력 수집**: 사용자가 단계별 질문에 답합니다. AWS S3 버킷을 연결하면 리전, 암호화, HTTPS 강제, 공개 차단, 태그를 자동으로 읽어 와 해당 질문을 대신 채웁니다.
2. **병합과 검증**: 클라우드 사실과 사용자 답변을 합치고, 필수 항목과 값의 타입을 입력 스키마로 검사합니다.
3. **파생 필드 계산**: 리전에서 국가를 구하고, 국외 이전 여부나 이전 근거 보유 여부처럼 규칙이 쓰는 값을 서버가 계산합니다. 계산식은 각 팩의 입력 스키마(`derivations`)에 JSON으로 적혀 있습니다. 같은 이름의 값을 요청에 넣어 보내도 서버 계산값이 덮어씁니다.
4. **규칙 평가**: 팩의 모든 규칙을 평가하고, 발동한 규칙 중 가장 엄격한 등급을 최종 결과로 정합니다.
5. **설명 생성**: 발동한 규칙, 일치한 사실, 근거 조문, 필요 조치, 검토자 체크리스트를 함께 돌려줍니다. 발동하지 않은 규칙도 평가 기록(trace)에 남습니다.

---

## 핵심 설계

### 판단 모델: 가장 엄격한 결과가 이긴다

```text
deny > manual_review > condition_allow > allow
```

점수를 더하는 방식은 쓰지 않습니다. 발동한 규칙 중 가장 엄격한 등급을 그대로 최종 결과로 쓰기 때문에, 심각한 위반 하나가 다른 항목에 가려지지 않고 결과의 이유를 규칙 단위로 설명할 수 있습니다. 발동한 규칙이 하나도 없으면 `allow` 가 아니라 `manual_review` 입니다.

### 모르면 통과시키지 않는다 (fail-closed)

- "모름"으로 답한 항목은 통과로 처리하지 않고 `manual_review` 나 `deny` 로 보냅니다.
- 모든 질문에 "모름"으로 답하면 5개 팩 모두 `deny` 가 나옵니다.
- 대상 리전을 알 수 없으면 "국내 처리"로 보지 않고 검토로 보냅니다.
- 리전을 보면 국외인데 사용자가 "국외 이전 아님"이라고 답한 경우, 리전에서 계산한 값을 우선합니다.

이 성질들은 테스트로 고정되어 있습니다(`backend/tests/test_fail_closed.py`).

### 법 요건은 코드가 아니라 데이터

규칙은 JSON으로 적습니다. 조건은 `all / any / not` 과 `eq / neq / in / is_null` 등 몇 가지 연산자만 씁니다.

```json
{
  "rule_id": "pipa-art-28-8-transfer-basis-missing",
  "article": "28",
  "decision": "deny",
  "when": {
    "all": [
      { "field": "transfer_outside_korea", "eq": true },
      { "field": "pipa_transfer_basis_available", "eq": false }
    ]
  },
  "required_actions": ["..."],
  "message": "..."
}
```

팩을 읽을 때 규칙 ID 중복과 잘못된 조건 형식을 검사해서, 오타 때문에 규칙이 조용히 죽는 일을 막습니다. 팩 파일을 고치면 서버를 다시 켜지 않아도 다음 요청부터 반영됩니다.

### 서버가 직접 읽은 사실은 요청으로 바꿀 수 없다

S3 버킷 검사 결과는 화면에 돌려주는 동시에 서버에도 보관하고, 응답에 `cloud_evidence_id` 를 붙입니다. 평가 요청에 이 ID가 있으면 서버는 보관해 둔 값을 쓰고, 요청에 담긴 같은 항목은 무시합니다. 결과에는 어떤 항목이 서버 조회값으로 고정됐는지, 요청 값과 달라서 교체된 항목이 무엇인지가 함께 나옵니다. ID가 없으면 평가는 되지만 "서버 검증 없음"으로 표시됩니다. 보관 시간은 기본 1시간이고 서버 메모리에만 둡니다.

### 기술 사실과 법적 판단을 섞지 않는다

클라우드에서 자동으로 채우는 값은 설정에서 관찰할 수 있는 사실뿐입니다(리전, 저장 암호화, HTTPS 강제, 공개 차단, 태그). 적법 근거, 동의, 계약, 위험평가처럼 법적 판단이 필요한 값은 자동으로 확정하지 않고 사용자 입력이나 "모름"으로 남깁니다. 각 사실에는 출처와 신뢰도(high / medium / low / unknown)가 함께 붙습니다.

---

## 보안 설계 요약

자세한 내용과 남은 위험은 [docs/SECURITY.md](docs/SECURITY.md)에 있습니다.

| 위험 | 대응 |
|---|---|
| 다른 사람이 우리 서버를 통해 고객 AWS 역할을 쓰는 문제(confused deputy) | 연결마다 서버가 만든 `ExternalId` 를 역할 신뢰 정책 조건으로 요구하고, 서버 저장값만 STS 호출에 사용 |
| 과도한 AWS 권한 | CloudFormation 템플릿이 지정한 버킷 하나에 S3 읽기 권한 5개만 부여. 쓰기 권한 4개는 `EnableRemediation=true` 일 때만 추가 |
| 설정 변경이 기존 설정을 망가뜨리는 문제 | 기존 KMS 암호화는 유지, 버킷 정책과 태그는 병합, 기존 값을 읽지 못하면 덮어쓰지 않고 중단 |
| 비밀 키 노출 | `SecretStr` 로 로그와 직렬화에서 가림. 저장하지 않음. 검증 오류 응답에 요청 본문을 되돌려 보내지 않음 |
| 클라우드 사실을 바꿔 보내 결과 조작 | 서버가 읽은 값을 보관하고, 평가 요청에서는 ID로 참조. 요청 값이 달라도 서버 값 사용 |
| 보고서에 스크립트 삽입 | 보고서의 모든 값을 이스케이프하고, 스크립트를 금지하는 CSP와 sandbox 프레임으로 한 번 더 차단 |
| 서버 자격증명 오남용 | 서버 자체 자격증명으로 임의 버킷을 읽는 live 조회는 기본으로 꺼 둠 |
| 입력값을 통한 조작 | 버킷 이름, Role ARN, 리전, 연결 ID, 태그 값을 AWS 형식에 맞춰 검증. 파일 이름은 디렉터리 밖으로 나가지 못하게 차단 |
| 내부 정보 노출 | 예상하지 못한 오류는 서버 로그에만 남기고 고정된 문구로 응답 |
| 누가 무엇을 했는지 모름, 기록 조작 | 로그인, 평가, 보고서, AWS 연결, 버킷 검사·설정 변경을 감사 로그에 기록(누가, 언제, IP, 결과). 기록마다 앞 기록의 해시를 이어 붙여 수정·삭제를 찾아냄. 비밀번호, 토큰, AWS 키는 기록하지 않음 |
| 로그인 없이 API 사용, 남의 AWS 연결 사용 | 로그인(`/api/v1/auth/login`)을 뺀 모든 API에 로그인 필요. AWS 연결과 버킷 검사 결과에 만든 사람을 기록하고, 다른 사람의 것은 "없음"과 같은 응답으로 거부 |

로그인은 관리자가 만든 계정(아이디와 비밀번호)으로 합니다. 비밀번호는 scrypt 해시로만 저장하고, 서버가 서명한 토큰(기본 8시간)을 `Authorization` 헤더로 주고받습니다. 쿠키를 쓰지 않아 다른 사이트가 사용자 대신 요청을 보낼 수 없고, 비밀번호를 바꾸거나 계정을 지우면 이전 토큰이 모두 무효가 됩니다. 같은 이름으로 5번 틀리면 5분 동안 잠깁니다. 권한 등급(관리자/일반)은 아직 없습니다.

---

## 검증

```bash
cd backend
pip install -r requirements-dev.txt

python -m unittest discover -s tests      # 테스트 270개
python scripts/audit_log.py verify        # 감사 로그 변조 여부 확인
python scripts/pack_report.py             # 규칙 통계, 팩 점검, 시나리오 결과
python scripts/fuzz_evaluate.py           # 무작위 입력 10,000건 검사
python scripts/unknown_sensitivity.py     # "모름"으로 바꿔도 결과가 안 변하는 답변 찾기
python scripts/benchmark.py               # 평가 1건 처리 시간
python scripts/generate_rule_cases.py     # 규칙별 발동 케이스 다시 만들기 (팩을 고친 뒤)
```

```bash
cd frontend
npm run lint
npm run build
npm run test:e2e    # 화면 자동 테스트 (운영 빌드 후 실행)
```

화면 자동 테스트는 Playwright가 백엔드와 프런트엔드를 직접 띄웁니다. 3000, 8000 포트가 비어 있어야 하고, 백엔드 패키지가 설치된 Python이 필요합니다(가상환경이면 `E2E_PYTHON` 에 경로 지정). 처음 한 번 `npx playwright install chromium` 으로 브라우저를 받거나, `PLAYWRIGHT_CHANNEL=msedge` 로 설치된 Edge를 씁니다.

GitHub Actions 설정(`.github/workflows/ci.yml`)은 위 백엔드 검사, 프런트엔드 lint, build, 화면 자동 테스트를 push 마다 실행하도록 되어 있습니다.

---

## 로컬 실행

### 1. 백엔드

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install boto3          # AWS 연동을 쓸 때만 필요
python scripts/manage_users.py add demo   # 로그인 계정 만들기 (비밀번호 10자 이상을 두 번 입력)
uvicorn app.main:app --reload
```

기본 주소는 `http://127.0.0.1:8000` 이고, API 문서는 `http://127.0.0.1:8000/docs` 에서 볼 수 있습니다.

환경 변수는 `backend/.env.example` 을 `backend/.env` 로 복사해서 채우면 서버가 시작할 때 읽습니다.

| 변수 | 용도 | 기본값 |
|---|---|---|
| `BORDER_CHECKER_CORS_ORIGINS` | API를 호출할 수 있는 브라우저 출처(쉼표로 구분) | localhost, 127.0.0.1 의 3000, 3001 포트 |
| `BORDER_CHECKER_AUTH_SECRET` | 로그인 토큰 서명 키(32자 이상). 비우면 서버를 켤 때마다 새 키를 만들어서 재시작하면 다시 로그인해야 함 | 없음 |
| `BORDER_CHECKER_AUTH_TOKEN_TTL_SECONDS` | 로그인 유지 시간 | 28800 (8시간) |
| `BORDER_CHECKER_USERS_FILE` | 계정 파일 위치 | `backend/data/users.json` |
| `BORDER_CHECKER_AUDIT_LOG_FILE` | 감사 로그 파일 위치 | `backend/data/audit_log.jsonl` |
| `BORDER_CHECKER_AWS_PRINCIPAL_ARN` | 고객 역할이 신뢰할 백엔드 IAM 주체 | 자리표시자 값 |
| `BORDER_CHECKER_AWS_CFN_TEMPLATE_URL` | CloudFormation 템플릿 공개 URL | 자리표시자 값 |
| `BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY` | 서버 자체 자격증명을 쓰는 live 조회 허용 | 꺼짐 |
| `BORDER_CHECKER_EVIDENCE_TTL_SECONDS` | 서버가 보관하는 클라우드 검사 결과의 유효 시간 | 3600 |
| `BORDER_CHECKER_POLICY_PACKS_DIR` | 정책 팩 폴더 위치(사내 팩을 더한 폴더를 쓸 때) | `backend/policy_packs` |
| `AWS_REGION`, `AWS_PROFILE` | 백엔드의 AWS 자격증명 설정 | 없음 |
| `AZURE_*` | Azure live 조회용 | 없음 |

### 2. 프런트엔드

```bash
cd frontend
npm ci
npm run dev
```

기본 주소는 `http://127.0.0.1:3000` 입니다. 백엔드 주소를 바꾸려면 `frontend/.env.local.example` 을 참고해 `NEXT_PUBLIC_API_BASE_URL` 을 설정합니다.

### 3. 데모 순서

1. 프런트엔드에 접속해 위에서 만든 계정으로 로그인한 뒤, 출발 리전과 도착 리전을 고릅니다. 출발 리전에 맞는 법제가 자동으로 선택되고, 도착 리전이 다른 지원 법제에 해당하면 수신국 검토가 추가됩니다.
2. 단계별 질문에 답합니다. AWS를 연결했다면 자동으로 확인된 항목은 질문에서 빠집니다.
3. 입력 검토 화면에서 값을 확인하고 평가를 실행합니다.
4. 최종 등급, 발동한 규칙, 근거 조문, 다음 조치를 확인합니다.
5. `보고서 인쇄 / PDF 저장` 을 누르면 서버가 같은 입력으로 다시 평가해 만든 보고서가 인쇄 창에 뜹니다. 인쇄 창에서 "PDF로 저장"을 고르면 파일로 받을 수 있습니다.

---

## 주요 API

| 메서드 | 경로 | 설명 |
|---|---|---|
| POST | `/api/v1/auth/login` | 로그인. 토큰 발급(이 API만 로그인 없이 호출 가능) |
| GET | `/api/v1/auth/me` | 현재 로그인한 사용자 |
| GET | `/api/v1/audit-logs` | 내 활동 기록(감사 로그 중 내 것만, 최신순) |
| GET | `/api/v1/packs` | 지원 정책 팩 목록 |
| GET | `/api/v1/packs/{pack_id}/detail` | 팩 메타데이터(출처, 가정, 한계, 시나리오) |
| GET | `/api/v1/packs/{pack_id}/rules` | 팩의 전체 규칙 |
| POST | `/api/v1/merge` | 입력 병합과 검증 결과 미리보기 |
| POST | `/api/v1/evaluate` | 정책 평가 실행. `cloud_evidence_id` 를 주면 서버가 보관한 클라우드 사실 사용 |
| POST | `/api/v1/report` | 여러 법제의 평가를 다시 실행해 인쇄용 HTML 보고서 반환 |
| POST | `/api/v1/cloud-connections/aws/start` | AWS 연결 시작(`connection_id`, `external_id`, CloudFormation 링크 발급) |
| POST | `/api/v1/cloud-connections/aws/complete` | Role ARN 등록과 `sts:AssumeRole` 확인 |
| POST | `/api/v1/cloud-discovery/aws/s3/check` | 연결된 역할로 S3 버킷 설정 검사 |
| POST | `/api/v1/cloud-discovery/aws/s3/apply-recommended-settings` | 선택한 권장 설정 적용 |
| POST | `/api/v1/cloud-discovery/aws/s3/check-with-keys` | Access Key 로 검사(로컬 시연 전용) |
| POST | `/api/v1/cloud-discovery/normalize` | 클라우드 조회 결과 JSON을 공통 필드로 정규화 |
| GET | `/api/v1/samples/demo` | GDPR 데모 시나리오 |

전체 24개 엔드포인트는 `/docs` 에서 확인할 수 있습니다. 로그인 API 말고는 모두 `Authorization: Bearer <토큰>` 헤더가 필요합니다.

---

## 클라우드 연동

### 자동으로 채우는 값

`current_region`, `encryption_at_rest`, `encryption_in_transit`, `access_control_in_place`, `data_type`, `contains_sensitive_data`, `uses_processor` 와 암호화 세부 정보 4개(`encryption_at_rest_effective`, `bucket_default_encryption_configured`, `kms_encryption_configured`, `encryption_source`)입니다.

- `encryption_in_transit` 는 버킷 정책에 "모든 주체, 모든 S3 작업에 대해 `aws:SecureTransport=false` 이면 거부" statement가 있을 때만 참입니다.
- `access_control_in_place` 는 Public Access Block 4개 항목이 모두 켜져 있을 때만 참입니다.
- `data_type`, `contains_sensitive_data`, `uses_processor` 는 AWS 기본 속성이 아니라서 S3 태그가 있을 때만 채워지고, 없으면 "모름"으로 남습니다.

### AWS 연결: IAM Role + ExternalId (권장)

1. 검사할 S3 버킷 이름을 입력하고, 권장 설정 적용까지 쓸 경우 `권장 설정 적용 권한도 부여` 를 체크한 뒤 `AWS 연결 시작` 을 누릅니다.
2. 서버가 `connection_id` 와 연결별 무작위 `external_id` 를 만듭니다.
3. AWS Console의 CloudFormation Quick Create 링크를 엽니다. `DemoBucketArn`, `ExternalId`, `EnableRemediation` 은 자동으로 채워집니다.
4. 스택을 만들면 `sts:ExternalId` 조건이 걸린 `BorderCheckerRole-*` 역할이 생깁니다.
5. 출력값 `RoleArn` 을 Border Checker에 붙여 넣고 `연결 확인` 을 누르면 백엔드가 `sts:AssumeRole` 을 시험합니다.
6. `버킷 검사` 를 누르면 확인된 사실이 평가 입력에 반영됩니다.
7. `권장 설정 적용` 을 누르면 미리보기에서 항목을 골라 적용할 수 있습니다.
   - 기본 암호화: 설정이 없을 때만 AES256을 설정하고, 기존 SSE-KMS 등은 그대로 둡니다.
   - HTTPS 전용 버킷 정책: 기존 statement를 유지한 채 거부 statement만 추가합니다. 이미 있으면 바꾸지 않습니다.
   - Public Access Block 4개 항목을 켭니다.
   - `data_type`, `contains_sensitive_data`, `uses_processor` 태그를 기존 태그에 병합합니다.
   - 기존 정책, 태그, 암호화 설정을 읽지 못하면 덮어쓰지 않고 중단합니다.

템플릿은 `backend/app/cloud_templates/aws_border_checker_role.yaml` 에 있습니다. `EnableRemediation` 기본값은 `false` 이고, `s3:CreateBucket` 권한은 의도적으로 넣지 않았습니다.

### AWS 연결: Access Key (로컬 시연 전용)

웹 화면에 Access Key ID, Secret Access Key, 리전, 버킷 이름을 직접 넣어 검사하는 간단한 방식입니다.

- 키는 데이터베이스, 파일, 브라우저 저장소 어디에도 저장하지 않고 요청을 처리하는 동안 메모리에서만 씁니다.
- 요청 본문은 로그로 남기지 않으며, 검증 오류 응답에도 본문을 되돌려 보내지 않습니다.
- 운영 환경에서는 이 방식이 아니라 IAM Role 방식을 써야 합니다.

읽기 검사에 필요한 권한은 `s3:GetBucketLocation`, `s3:GetEncryptionConfiguration`, `s3:GetBucketTagging`, `s3:GetBucketPolicy`, `s3:GetBucketPublicAccessBlock` 5개입니다. 권장 설정 적용에는 `s3:PutEncryptionConfiguration`, `s3:PutBucketTagging`, `s3:PutBucketPolicy`, `s3:PutBucketPublicAccessBlock` 4개가 더 필요합니다.

### Mock 모드와 live 모드

`/api/v1/cloud-discovery/aws`, `/azure` 는 조회 결과 JSON을 직접 넘기는 mock 모드로 클라우드 SDK 없이 동작합니다.

```bash
curl -X POST http://127.0.0.1:8000/api/v1/cloud-discovery/aws ^
  -H "Content-Type: application/json" ^
  -d "{\"resource_type\":\"s3_bucket\",\"resource_id\":\"customer-records-prod\",\"mode\":\"mock\",\"sample_discovery\":{\"region\":\"ap-northeast-2\",\"encryption\":{\"default_sse_enabled\":true}}}"
```

같은 엔드포인트의 live 모드는 서버 자체 자격증명(AWS 프로필, Azure 서비스 주체)으로 리소스를 읽습니다. 열어 두면 로그인한 사용자 누구나 서버를 통해 그 자격증명이 닿는 모든 리소스(자기 것이 아닌 것 포함)의 설정을 읽을 수 있으므로 기본으로 꺼져 있습니다. 신뢰할 수 있는 환경에서만 `BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY=true` 로 켭니다. Azure는 `azure-identity`, `azure-mgmt-storage` 설치와 `AZURE_*` 변수 설정이 필요합니다.

---

## 정책 팩

| 팩 | 규칙 파일 | 입력 스키마 |
|---|---|---|
| EU GDPR | `backend/policy_packs/gdpr/gdpr_pack_v3.json` | `input_schema_v2.json` |
| Saudi PDPL | `backend/policy_packs/saudi_pdpl/saudi_pdpl_pack_v1.json` | `input_schema_v1.json` |
| Korea PIPA | `backend/policy_packs/korea_pipa/pipa_pack_v1.json` | `input_schema_v1.json` |
| Brazil LGPD | `backend/policy_packs/lgpd/lgpd_pack_v1.json` | `input_schema_v1.json` |
| Taiwan PDPA | `backend/policy_packs/taiwan_pdpa/taiwan_pack_v1.json` | `input_schema_v1.json` |

각 폴더에는 위 두 파일과 함께 `manifest.json` 이 있습니다. 서버는 `manifest.json` 이 있는 폴더를 정책 팩으로 자동 등록합니다.

법제마다 다른 내용은 모두 팩 파일에 있습니다.

| 내용 | 위치 |
|---|---|
| 규칙 | 규칙 파일 `rules` |
| 파생 필드 계산(국외 이전 여부, 이전 근거 보유 여부 등) | 입력 스키마 `derivations` (작은 JSON 계산식) |
| 설명문의 법제 용어("국외이전", "국제전송") | 규칙 파일 `transfer_wording` |
| 검토자 체크리스트 | 규칙 파일 `reviewer_checklist` |
| 팩 전용 필드의 한국어 이름 | 규칙 파일 `field_labels` |
| 클라우드 사실의 필드 이름 대응 | 입력 스키마 `cloud_fact_aliases` |

### 새 법제를 추가하려면

`backend/policy_packs/<폴더>/` 에 `manifest.json`, 입력 스키마, 규칙 파일을 만들면 코드를 고치지 않고 새 법제를 평가합니다. `manifest.json` 의 `countries` 에 나라를 적으면 그 나라 리전을 골랐을 때 화면이 이 법제를 자동으로 고르고, 전용 질문이 없으므로 입력 스키마에서 질문을 자동으로 만들어 보여 줍니다(`GET /api/v1/packs/{pack_id}/form`). 자동 생성 질문은 문구가 투박하니, 다듬은 질문이 필요하면 `frontend/app/guided-pack-config.ts` 에 직접 정의하면 됩니다. 기존 5개 법제는 직접 쓴 질문을 그대로 씁니다.

파일 형식과 계산식 문법은 [docs/ADDING_A_PACK.md](docs/ADDING_A_PACK.md)에 있습니다. 추가한 뒤 `python scripts/pack_report.py` 를 실행하면 스키마에 없는 필드를 쓰는 규칙이나 계산식, 중복 ID, 도달할 수 없는 규칙을 바로 확인할 수 있습니다.

---

## 폴더 구조

```text
backend/
  app/api/            HTTP 엔드포인트
  app/services/       병합, 파생 필드, 규칙 평가, 설명 생성, 팩 로딩과 점검
  app/services/cloud_discovery/   AWS, Azure 조회와 정규화, S3 권장 설정 적용
  app/schemas/        요청, 응답 모델과 입력 형식 검증
  app/core/           상수, 환경 설정, 오류 처리
  policy_packs/       법제별 규칙과 입력 스키마(JSON)
  sample_inputs/      실행 가능한 시나리오 입력, 규칙별 발동 케이스
  scripts/            통계, 무작위 검사, 민감도 분석, 벤치마크
  tests/              자동 테스트
frontend/
  app/                Next.js 화면(단계별 입력, AWS 연동 패널, 결과 화면)
docs/                 보안 설계, 검증 결과, 정책 팩 추가 방법
```

---

## 한계

- 규칙은 법 조문을 실무 점검 항목으로 단순화한 것이며, 개별 사안의 법적 판단을 대신하지 않습니다.
- 입력은 사용자가 사실대로 답한다고 가정합니다. 서버가 직접 읽은 클라우드 사실은 `cloud_evidence_id` 로 고정할 수 있지만, 사람이 답하는 법적 항목은 검증할 방법이 없습니다.
- PDF는 서버가 만든 HTML 보고서를 브라우저 인쇄 기능으로 저장하는 방식입니다. 서버가 PDF 파일을 직접 만들지는 않습니다.
- 로그인과 감사 로그는 있지만 권한 등급(관리자/일반)은 없습니다. 계정 관리와 전체 감사 로그 조회는 서버의 명령줄 스크립트로만 합니다.
- AWS는 S3 버킷만, Azure는 Storage Account 정규화만 지원합니다. 실제 AWS, Azure 계정에 연결한 자동 테스트는 없고 SDK를 흉내 낸 테스트만 있습니다.
- 국가와 리전 매핑, EU 적정성 결정 국가 목록은 코드에 고정되어 있어 제도가 바뀌면 직접 고쳐야 합니다.
- 연결 정보는 로컬 JSON 파일에 저장합니다. 서버를 여러 대로 늘리는 구성은 고려하지 않았습니다.
- 알려진 불일치와 개선 후보는 [docs/VERIFICATION.md](docs/VERIFICATION.md)의 "알려진 문제"에 정리했습니다.

---

## 팀

단국대학교 3인 팀 졸업작품입니다. 팀이 만든 원본은 [fd020603/BC-main-main](https://github.com/fd020603/BC-main-main)에 있습니다.
