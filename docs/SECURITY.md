# 보안 설계와 위협 모델

Border Checker가 무엇을 지키려 하는지, 어떤 공격을 가정했는지, 무엇을 막았고 무엇이 남아 있는지를 정리한 문서입니다. "대응" 열의 항목은 모두 코드와 테스트로 확인할 수 있습니다.

## 1. 지켜야 할 것

| 자산 | 왜 중요한가 |
|---|---|
| 고객 AWS 계정의 S3 버킷 설정 | 읽기만으로도 보안 구성이 드러나고, 쓰기는 버킷 정책과 암호화를 바꿀 수 있음 |
| AWS 자격증명 (Access Key, 임시 세션 토큰) | 유출되면 고객 계정에 직접 접근 가능 |
| 백엔드 자체의 클라우드 자격증명 | 여러 고객 역할을 맡을 수 있는 권한의 출발점 |
| 평가 결과의 무결성 | 잘못된 `allow` 는 실제 법 위반으로 이어질 수 있음 |
| 서버 내부 정보 | 파일 경로, 계정 ID, ARN은 다음 공격의 단서가 됨 |

## 2. 구성과 신뢰 경계

```mermaid
flowchart LR
    B[브라우저<br/>Next.js 화면] -- HTTP JSON --> A[FastAPI 백엔드]
    A -- sts:AssumeRole<br/>+ ExternalId --> R[고객 계정의<br/>BorderCheckerRole]
    R -- 버킷 1개에 한정된<br/>읽기 / 선택적 쓰기 --> S[(S3 버킷)]
    A --> F[(로컬 파일<br/>정책 팩, 연결 정보)]
```

- 브라우저에서 오는 값은 모두 신뢰하지 않습니다. 형식을 검사하고, 파생 필드는 서버가 다시 계산합니다.
- 백엔드와 고객 AWS 계정 사이의 경계는 IAM 역할과 `ExternalId` 로 지킵니다.
- 정책 팩 파일은 저장소에 포함된 신뢰하는 데이터입니다. 사용자가 팩을 올리는 기능은 없습니다.

## 3. 위협과 대응

### 3.1 AWS 연동

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| **Confused deputy**: 공격자가 다른 고객의 Role ARN을 알아내 우리 백엔드를 통해 그 역할을 사용 | 연결마다 서버가 UUID4 `ExternalId` 를 만들고, CloudFormation 템플릿이 역할 신뢰 정책에 `sts:ExternalId` 조건을 겁니다. STS 호출에는 서버에 저장한 값만 쓰고, 요청으로 받은 값은 쓰지 않습니다. | `test_api_endpoints.py::AwsConnectionFlowTests`, `test_cloud_collectors.py::AssumeRoleTests` |
| 역할에 과도한 권한 부여 | 템플릿이 지정한 버킷 ARN 하나에 S3 읽기 권한 5개만 줍니다. 쓰기 권한 4개는 `EnableRemediation=true` 일 때만 추가되고 기본값은 `false` 입니다. `s3:CreateBucket`, 객체 읽기(`s3:GetObject`) 권한은 없습니다. | `backend/app/cloud_templates/aws_border_checker_role.yaml` |
| 버킷 이름에 `*` 를 넣어 역할 범위를 계정 전체로 넓힘 | 버킷 이름을 S3 명명 규칙(소문자, 숫자, 점, 하이픈, 3~63자)으로 검증하므로 `*` 나 ARN 형태는 거부됩니다. | `test_api_hardening.py::test_wildcard_bucket_cannot_widen_the_cloudformation_role` |
| 연결 확인 전에 버킷 검사 호출 | 연결 상태가 `connected` 이고 Role ARN이 등록된 경우에만 검사합니다. | `test_check_requires_a_completed_connection` |
| 서버 자체 자격증명 오남용: live 조회로 서버 권한이 닿는 아무 버킷(다른 고객 것 포함)이나 읽음 | live 조회는 기본으로 꺼져 있고 `BORDER_CHECKER_ENABLE_AMBIENT_LIVE_DISCOVERY=true` 일 때만 동작합니다. 꺼져 있으면 403을 돌려주고 SDK를 호출하지 않습니다. | `test_api_hardening.py::AmbientLiveDiscoveryTests` |

### 3.2 로그인과 소유자 확인

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| 로그인 없이 API 사용 | `/api/v1/auth/login` 을 뺀 모든 `/api/v1` 라우트에 로그인 의존성을 겁니다. 테스트가 실제 라우트 목록을 돌며 토큰 없는 요청이 401인지 확인하므로, 나중에 의존성 없이 추가한 라우트도 잡힙니다. | `test_auth.py::LoginRequiredTests` |
| `connection_id` 를 알아낸 다른 사용자가 그 연결로 버킷 검사, 설정 변경, Role ARN 바꿔치기 | 연결에 만든 사람(`owner`)을 저장하고, 조회와 갱신마다 로그인한 사용자와 비교합니다. 다른 사람의 연결은 없는 연결과 똑같은 응답이라 존재 여부도 알 수 없습니다. 로그인 도입 전에 저장된(소유자가 없는) 연결은 아무도 쓸 수 없습니다. | `test_auth.py::OwnershipTests` |
| 다른 사용자의 버킷 검사 결과(`cloud_evidence_id`)를 평가, 병합, 보고서에 사용 | 검사 결과에도 소유자를 저장하고, 다른 사람의 ID는 없는 ID와 같은 400으로 거부합니다. | `test_other_user_cannot_use_someone_elses_cloud_check` |
| 비밀번호 유출 | 비밀번호는 salt를 붙인 scrypt 해시로만 저장합니다. 계정 파일(`backend/data/users.json`)은 git에서 제외합니다. | `test_passwords_are_stored_only_as_salted_hashes` |
| 계정 존재 여부 알아내기 | 없는 사용자와 틀린 비밀번호에 같은 응답을 주고, 없는 사용자도 가짜 해시로 같은 시간 동안 검사합니다. | `test_wrong_password_and_unknown_user_get_the_same_answer` |
| 비밀번호 무차별 대입 | 같은 사용자 이름으로 15분 안에 5번 틀리면 5분 동안 잠급니다. 없는 사용자 이름도 똑같이 잠가서 잠금으로 계정 존재를 알 수 없습니다. | `test_repeated_failures_lock_the_username_even_for_the_right_password` |
| 토큰 위조, 재사용 | 토큰은 HMAC-SHA256으로 서명하고 만료 시간(기본 8시간)이 있습니다. 비밀번호의 지문을 담아서 비밀번호를 바꾸거나 계정을 지우면 이전 토큰이 모두 무효가 됩니다. 서명 키가 32자보다 짧으면 쓰지 않습니다. | `test_auth.py::TokenTests` |
| 다른 사이트가 사용자 대신 요청 (CSRF) | 토큰을 쿠키가 아니라 `Authorization` 헤더로 보내므로 브라우저가 자동으로 붙이지 않습니다. CORS credentials는 계속 꺼져 있습니다. | `test_cors_preflight_allows_the_authorization_header` |
| 공용 PC에서 다음 사람이 이전 사용자의 답변을 봄 | 토큰은 탭을 닫으면 사라지는 `sessionStorage` 에 둡니다. 로그아웃하면 브라우저에 저장된 답변도 지웁니다. | `frontend/e2e/guided-flow.spec.ts` |

### 3.3 감사 로그

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| 누가 언제 무엇을 했는지 알 수 없음 | 로그인(성공·실패·잠김), 평가, 보고서, AWS 연결 시작·확인, 버킷 검사, 권장 설정 적용, 서버 자격증명 조회를 기록합니다. 기록마다 사용자, 시각(UTC), 클라이언트 IP, 요청 ID, 결과(성공·실패·거부)와 팩·등급·버킷 같은 요약이 남습니다. 응답 헤더 `X-Request-ID` 로 화면 문제와 기록을 이을 수 있습니다. | `test_audit_log.py::RecordedEventTests` |
| 남의 자원을 노린 시도가 "없음"에 묻힘 | 사용자에게는 없는 자원과 같은 응답을 주지만, 감사 로그에는 `denied` 와 `reason: not_owner` 로 따로 남깁니다. | `test_using_someone_elses_connection_is_recorded_as_an_ownership_denial` |
| 기록에 비밀 값이 남음 | 이벤트마다 정해 둔 항목만 넘기고, 짧은 문자열·숫자·목록이 아닌 값은 버립니다. 비밀번호, 토큰, AWS 비밀 키, 세션 토큰, Access Key ID, ExternalId가 기록에 없는지 테스트합니다. | `test_passwords_tokens_and_aws_keys_do_not_reach_the_log` |
| 기록 수정, 삭제, 순서 바꾸기 | 기록마다 앞 기록의 SHA-256을 담고, 자기 해시는 그 값까지 포함해 계산합니다(해시 체인). 한 줄을 고치거나 지우거나 순서를 바꾸면 그 지점부터 체인이 끊기고, `python scripts/audit_log.py verify` 가 줄 번호와 함께 알려 줍니다. | `test_audit_log.py::TamperEvidenceTests` |
| 다른 사용자의 활동 엿보기 | API(`GET /api/v1/audit-logs`)는 로그인한 사용자 자신의 기록만 돌려줍니다. 전체 기록은 서버에서 스크립트로만 봅니다. | `test_users_see_only_their_own_entries_newest_first` |

### 3.4 권장 설정 적용 (쓰기 작업)

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| 강한 암호화(SSE-KMS)를 AES256으로 낮춤 | 기본 암호화가 이미 있으면 건드리지 않습니다. | `test_review_fixes.py::test_existing_kms_encryption_is_not_downgraded` |
| 기존 버킷 정책 statement 삭제 | 기존 정책을 읽어 HTTPS 강제 statement만 추가합니다. | `test_existing_policy_statements_are_preserved` |
| 기존 설정을 읽지 못했는데 "없음"으로 보고 덮어씀 | "설정 없음" 오류 코드가 아닌 실패(권한 부족, 일시 오류)에서는 적용을 중단합니다. | `test_policy_read_failure_aborts_instead_of_overwriting`, `test_tag_read_failure_aborts_instead_of_overwriting` |
| 원하지 않는 항목까지 변경 | 암호화, 공개 차단, HTTPS 정책, 태그를 항목별로 선택해 적용합니다. | `test_only_selected_settings_are_applied` |
| HTTPS 강제를 실제보다 낙관적으로 판단 | 효과가 `Deny`, 주체가 전체, 작업이 S3 전체, 조건이 `aws:SecureTransport=false` 인 statement만 인정합니다. | `test_review_fixes.py::SecureTransportDetectionTests` |

### 3.5 자격증명과 비밀 값

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| Secret Access Key가 로그나 직렬화 결과에 남음 | `SecretStr` 로 받아 `repr` 과 JSON 출력에서 가립니다. 저장하지 않고 요청 처리 중에만 씁니다. | `test_cloud_connections.py::test_access_key_schema_masks_secret_values` |
| 검증 오류 응답에 비밀 키가 되돌아옴 | FastAPI 기본 422 응답은 거부된 입력을 그대로 담습니다. 필수 값이 빠진 요청에서는 본문 전체(비밀 키 포함)가 응답에 실렸습니다. 필드 이름과 오류 종류만 돌려주도록 바꿨습니다. | `test_api_hardening.py::test_validation_error_does_not_echo_secret_access_key` |
| 브라우저 저장소에 키가 남음 | 프런트엔드는 키를 React 상태에만 두고 `localStorage` 에는 입력 폼 값만 저장합니다. | `frontend/app/context/aws-integration-context.tsx` |

### 3.6 입력 처리

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| 경로 조작으로 임의 파일 읽기 (`../`, 절대 경로) | 파일 이름은 한 단계 이름만 허용하고, 실제 경로가 기준 디렉터리 안에 있는지 다시 확인합니다. | `test_review_fixes.py::PathTraversalTests` |
| 형식이 틀린 값으로 AWS 호출이나 ARN, URL 조립 | 버킷 이름, Role ARN, 리전, 연결 ID, Access Key ID, 태그 값을 정규식으로 검증합니다. | `test_api_hardening.py::InputValidationTests` |
| 문자열 `"true"` 같은 잘못된 타입이 조용히 "미확인"으로 처리됨 | 입력 스키마의 타입과 다르면 평가 전에 400으로 거부합니다. | `test_fail_closed.py::InputTypeValidationTests` |
| 파생 값을 직접 넣어 결과 조작 (`adequacy_decision_exists=true` 등) | 파생 필드는 병합 뒤 서버가 다시 계산해 덮어씁니다. | `test_caller_cannot_override_derived_fields` |
| 클라우드에서 읽은 사실을 바꿔 보냄 (암호화 꺼짐 → 켜짐) | 버킷 검사 결과를 서버가 보관하고 `cloud_evidence_id` 를 발급합니다. 평가 요청에 이 ID가 있으면 보관한 값을 쓰고, `aws_data` 와 `policy_data` 의 같은 항목은 무시합니다. 교체된 항목은 응답에 표시됩니다. 없는 ID나 만료된 ID는 무시하지 않고 400으로 거부합니다. | `test_cloud_evidence.py` |
| 보고서에 스크립트 삽입 (데이터셋 이름에 `<script>` 등) | 보고서에 넣는 모든 값을 HTML 이스케이프합니다. 추가로 보고서 문서와 응답 헤더에 스크립트를 전부 금지하는 CSP를 넣고, 화면에서는 `allow-scripts` 가 없는 sandbox 프레임으로만 엽니다. | `test_report.py::test_user_text_is_escaped_and_scripts_are_forbidden` |
| 엔진이 내지 않은 결과로 보고서 위조 | 보고서 엔드포인트는 결과를 입력으로 받지 않고, 받은 답변으로 서버가 다시 평가한 결과만 보고서에 씁니다. | `test_report.py::test_report_decision_always_matches_the_engine` |
| 리전은 국외인데 "국외 이전 아님"으로 답해 이전 규칙 회피 | 리전에서 계산한 값이 국외를 가리키면 그 값을 우선합니다. | `test_declared_no_transfer_cannot_hide_a_foreign_target_region` |

### 3.7 정보 노출과 브라우저

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| 오류 메시지로 내부 경로, 계정 ID, ARN 노출 | 예상하지 못한 오류는 서버 로그에만 남기고 고정 문구로 응답합니다. AWS 오류는 오류 코드만 돌려줍니다. | `test_internal_error_returns_generic_message`, `test_aws_error_helpers_return_only_the_error_code` |
| 다른 사이트의 스크립트가 사용자의 브라우저로 API 호출 | CORS 허용 출처를 명시적으로만 받고 `*` 는 무시합니다. 쿠키를 쓰지 않으므로 credentials는 꺼 두었고, 메서드는 GET, POST, 헤더는 Content-Type만 허용합니다. | `test_api_hardening.py::CorsSettingsTests` |

### 3.8 평가 결과의 무결성

| 위협 | 대응 | 확인 방법 |
|---|---|---|
| "모름" 답변이 통과로 처리됨 | 모르는 값은 검토나 거부로 보냅니다. 모든 답이 "모름"이면 5개 팩 모두 `deny` 입니다. | `test_fail_closed.py::UnknownInputTests` |
| 규칙이 하나도 발동하지 않아 통과됨 | 발동 규칙이 없으면 `manual_review` 입니다. | `test_evaluation_service.py::test_no_triggered_rules_routes_to_manual_review` |
| 팩이 등급 순서를 빠뜨려 `deny` 가 무시됨 | 팩이 정의하지 않은 등급은 기본 순서로 보충합니다. | `resolution_service.resolve_final_decision` |
| 팩 오타로 규칙이 조용히 죽음 | 로딩 시 ID 중복과 조건 형식을 검사하고, 테스트에서 스키마에 없는 필드와 도달 불가능한 규칙을 찾습니다. | `test_pack_integrity.py` |
| 동시에 들어온 요청이 연결 정보를 서로 덮어씀 | 연결 정보 파일의 읽기-수정-쓰기를 잠금으로 보호하고, 임시 파일에 쓴 뒤 교체합니다. | `test_concurrent_connection_creation_keeps_every_record` |

## 4. 남아 있는 위험

아래는 알고 있지만 해결하지 않은 것들입니다. 이 프로젝트를 로컬이나 신뢰하는 내부망 밖에서 쓰려면 먼저 해결해야 합니다(특히 TLS와 요청 횟수 제한).

| 위험 | 현재 상태 | 해결 방향 |
|---|---|---|
| 권한 등급 없음 | 로그인과 소유자 확인은 있지만(3.2), 로그인한 사용자는 모두 같은 권한입니다. 계정은 서버에서 명령줄 스크립트로만 만들고, 2단계 인증이나 비밀번호 재설정 화면은 없습니다. 로그인 실패 잠금은 서버 메모리에 있어서 서버를 여러 대로 늘리면 서버마다 따로 셉니다. | 관리자/검토자 역할, 외부 인증(SSO) 연동 |
| 검증되지 않은 클라우드 사실 | `cloud_evidence_id` 없이 평가를 요청하면 클라우드 항목도 요청에 담긴 값을 그대로 씁니다. 이 경우 응답과 보고서에 "서버 검증 없음"으로 표시될 뿐 막지는 않습니다. 사람이 답하는 법적 항목은 어느 경우에도 검증하지 못합니다. | 운영에서는 클라우드 항목에 ID를 필수로 요구 |
| 보고서 식별값의 한계 | 보고서의 SHA-256 값은 내용을 식별할 뿐 서명이 아니어서 누가 만들었는지 증명하지 못합니다. 검사 결과는 서버 메모리에 1시간 보관되며, 만든 사용자만 쓸 수 있습니다. | 서버 키로 보고서 서명 |
| 연결 정보 평문 저장 | `ExternalId`, Role ARN이 `backend/data/cloud_connections.json` 에 평문으로 저장됩니다. 연결은 만료되지 않습니다. | 데이터베이스 저장, 만료 시간, 삭제 기능 |
| Access Key 흐름 | 키가 요청 본문으로 백엔드에 전달됩니다. 로컬 시연 전용입니다. | 운영에서는 엔드포인트 비활성화 |
| 전송 구간 암호화 | 개발 서버는 HTTP로 동작합니다. | 운영에서는 TLS 종단(리버스 프록시) 필수 |
| 요청 횟수 제한 없음 | 반복 호출로 AWS API 호출을 유발할 수 있습니다. | 요청 제한, 요청 크기 제한 |
| 감사 로그의 한계 | 해시 체인은 일부 수정을 드러낼 뿐, 파일에 쓰기 권한이 있는 사람이 파일 전체를 다시 계산해 쓰는 것은 막지 못합니다. 기록 쓰기에 실패하면(디스크 가득 참 등) 서버 로그에 오류를 남기고 요청은 그대로 처리합니다. 파일 하나에 계속 쌓이며 보관 기간과 순환이 없고, 서버를 여러 대로 늘리면 서버마다 따로 기록합니다. 클라이언트 IP는 바로 앞 연결 기준이라 리버스 프록시 뒤에서는 uvicorn `--proxy-headers` 설정이 필요합니다. | 서버가 고칠 수 없는 저장소(WORM, 별도 로그 수집기)로 전송, 마지막 해시를 주기적으로 외부에 기록 |
| 의존성 취약점 점검 없음 | 버전은 고정되어 있지만 자동 점검은 없습니다. | `pip-audit`, `npm audit` 를 CI에 추가 |

## 5. 보안 문제를 발견했다면

저장소 이슈로 알려 주세요. 실제 자격증명이나 계정 정보는 이슈에 적지 마세요.
