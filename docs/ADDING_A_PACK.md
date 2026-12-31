# 새 법제(정책 팩) 추가하기

Python이나 화면 코드를 고치지 않고 JSON 파일만으로 새 법제를 추가할 수 있습니다. 화면에 전용 질문이 없는 팩은 입력 스키마에서 질문을 자동으로 만들어 보여 줍니다(6장).

실제로 JSON만으로 동작하는 예시가 `backend/tests/fixtures/example_pack/` 에 있습니다(테스트용 가상 법제 "PDPX"). 아래 설명은 이 예시를 기준으로 합니다.

## 1. 폴더와 파일

`backend/policy_packs/` 아래에 폴더를 하나 만들고 파일 세 개를 넣습니다. `manifest.json` 이 있는 폴더는 서버가 자동으로 찾습니다. 서버를 다시 켤 필요가 없고, 2초 안에 반영됩니다.

```text
backend/policy_packs/example_pack/
  manifest.json            팩 ID와 파일 이름
  input_schema_v1.json     입력 항목, 파생 필드 계산식
  example_pack_v1.json     규칙, 설명 문구, 검토 체크리스트
```

`manifest.json`:

```json
{
  "pack_id": "example_pdpx",
  "display_order": 900,
  "pack_file": "example_pack_v1.json",
  "schema_file": "input_schema_v1.json",
  "countries": ["SG"]
}
```

- `pack_id` 는 소문자, 숫자, `_` 만 씁니다. 규칙 파일 안의 `pack_id` 와 같아야 합니다.
- `display_order` 는 목록 순서입니다. 기존 팩은 10~50 입니다.
- `countries` 는 이 법제가 적용되는 나라의 ISO 코드 목록입니다(선택). 화면에서 이 나라의 AWS 리전을 출발지로 고르면 이 법제가 자동으로 선택됩니다. `EU_EEA_COUNTRIES` 처럼 공통 목록 이름도 쓸 수 있습니다.
- 정책 팩 폴더 위치는 환경 변수 `BORDER_CHECKER_POLICY_PACKS_DIR` 로 바꿀 수 있습니다.

## 2. 입력 스키마

기존 팩과 같은 `groups` 구조(`collected_fields.auto`, `collected_fields.semi_auto`, `manual_context_fields`, `derived_fields`)에 더해 아래 항목을 씁니다.

| 키 | 필수 | 내용 |
|---|---|---|
| `derivations` | 예 | 파생 필드 계산식 목록. 위에서부터 차례로 계산하고, 뒤의 식은 앞에서 계산한 값을 읽을 수 있습니다 |
| `value_sets` | 아니오 | 계산식에서 이름으로 쓰는 국가 목록. 예: `{"PDPX_APPROVED_COUNTRIES": ["JP", "KR", "UK"]}` |
| `cloud_fact_aliases` | 아니오 | 클라우드 검사 결과의 공통 이름을 이 팩의 필드 이름으로 연결. 예: `{"contains_sensitive_data": "contains_special_data"}` |

`derivations` 예시:

```json
"derivations": [
  {"field": "target_country", "expr": {"country_of_region": {"field": "target_region"}}},
  {"field": "target_country_known", "expr": {"not_null": {"field": "target_country"}}},
  {"field": "transfer_outside_pdpx", "expr": {"if": [
    {"is_null": {"field": "target_country"}},
    {"const": null},
    {"neq": [{"field": "target_country"}, {"const": "SG"}]}
  ]}}
]
```

계산식에는 `note` 키로 설명을 붙일 수 있습니다(계산에는 쓰이지 않습니다).

### 계산식 문법

계산식은 키가 하나인 JSON 객체이고, 그 키가 연산자입니다.

| 연산자 | 형태 | 결과 |
|---|---|---|
| `field` | `{"field": "x"}` | 답변 또는 앞에서 계산한 값. 없으면 `null` |
| `const` | `{"const": "KR"}` | 고정 값 |
| `is_true` / `is_false` | `{"is_true": 식}` | 값이 정확히 `true` / `false` 인지 |
| `is_null` / `not_null` | `{"is_null": 식}` | 값이 `null`(모름 또는 없음)인지 |
| `eq` / `neq` | `{"eq": [식, 식]}` | 같은지 / 다른지. `true` 와 `1` 은 다른 값으로 봅니다 |
| `in` | `{"in": [식, ["EU", "EEA"]]}` | 목록 안의 값 중 하나인지 |
| `in_set` | `{"in_set": [식, "목록이름"]}` | `value_sets` 또는 공통 목록(`EU_EEA_COUNTRIES`, `EU_ADEQUACY_COUNTRIES`)에 있는지 |
| `all` / `any` | `{"all": [식, ...]}` | 모두 / 하나라도 정확히 `true` 인지 |
| `not` | `{"not": 식}` | 식이 정확히 `true` 가 아니면 `true` |
| `if` | `{"if": [조건, 참일 때, 아닐 때]}` | 조건이 정확히 `true` 면 두 번째, 아니면 세 번째 식의 값 |
| `country_of_region` | `{"country_of_region": 식}` | AWS 리전 코드를 국가 코드로. 모르는 리전이면 `null` |

"정확히 `true`" 가 핵심입니다. "모름"(`null`)은 어떤 연산자에서도 "예"로 취급되지 않아서, 답이 비어 있을 때 허용 쪽으로 기울지 않습니다.

규칙의 `when` 조건은 기존 문법(`field` + `eq` / `neq` / `in` / `is_null` 등, `all` / `any` / `not`) 그대로입니다. 계산식 문법을 따로 둔 이유는 파생 필드가 참·거짓만이 아니라 `null` 이나 국가 코드 같은 값도 만들어야 하고, "리전이 국외이면 사용자 답보다 우선" 같은 우선순위를 `if` 로 표현해야 하기 때문입니다.

## 3. 규칙 파일

기존 팩과 같은 필수 키(`pack_id`, `rules`, `sample_scenarios` 등)에 더해 아래 항목을 씁니다.

| 키 | 내용 |
|---|---|
| `transfer_wording` | 설명문에서 국외 이전을 부르는 방법. `flag`(국외 이전 여부를 담은 필드), `label`(법제 이름), `noun`("국외이전", "국제전송" 등). `when_false` 로 "국외 이전 아님" 문장을 조건에 따라 바꿀 수 있습니다 |
| `reviewer_checklist` | 검토자 체크리스트 문장 목록. 각 항목은 `{"when": 계산식, "text": "문장"}` 이고, 계산식에서 `final_decision`(최종 등급)도 읽을 수 있습니다. 없으면 `[]` |
| `field_labels` | 이 팩에만 있는 필드의 한국어 이름. 평가 기록과 보고서에 쓰입니다. 공통 필드 이름은 `app/core/constants.py` 에 있습니다 |

```json
"transfer_wording": {"flag": "transfer_outside_pdpx", "label": "가상 법제 PDPX", "noun": "역외 이전"},
"reviewer_checklist": [
  {"when": {"is_true": {"field": "transfer_outside_pdpx"}}, "text": "PDPX 역외 이전 동의 또는 승인국 계약을 확인하세요."},
  {"when": {"in": [{"field": "final_decision"}, ["deny", "manual_review"]]}, "text": "PDPX 담당자 검토를 거치세요."}
]
```

## 4. 점검

```bash
cd backend
python scripts/pack_report.py
python -m unittest discover -s tests
```

- 팩을 불러올 때 계산식 문법 오류, 없는 목록 이름, 규칙 ID 중복, 잘못된 규칙 조건은 바로 거부됩니다.
- `pack_report.py` 의 lint는 철자가 틀린 필드 이름(스키마에 없는 필드를 읽는 계산식, 규칙, 체크리스트), 계산식이 없는 파생 필드, 빠진 `transfer_wording` 을 보고합니다. 계산식은 없는 필드를 오류 없이 `null` 로 읽기 때문에, 철자 오류는 이 점검이 아니면 잘못된 결과로만 드러납니다.
- 새 팩도 기존 테스트(`test_pack_integrity.py` 의 lint, 규칙 조건 모순 검사, 4개 등급 존재 여부, `scripts/fuzz_evaluate.py`)에 자동으로 포함됩니다.
- 실행 가능한 시나리오(`sample_inputs/pack_scenarios.json`)와 규칙별 발동 케이스(`python scripts/generate_rule_cases.py`)를 추가하면 시나리오 회귀 테스트에도 들어갑니다.

## 5. 아직 코드에 남아 있는 것

| 항목 | 위치 | 이유 |
|---|---|---|
| 기존 5개 법제의 다듬은 질문 | `frontend/app/guided-pack-config.ts` | 자동 생성보다 문구와 표시 조건이 정교해서 그대로 둠(6장) |
| 기존 5개 법제를 리전으로 고르는 규칙 | `frontend/app/pack-ui-registry.ts` | 기존 동작 유지. 새 팩은 `manifest.json` 의 `countries` 로 고름 |
| AWS 리전과 국가 매핑, EU/EEA 및 EU 적정성 국가 목록 | `backend/app/core/constants.py` | 모든 팩이 함께 쓰는 참조 데이터. 팩 전용 목록은 `value_sets` 로 추가 |
| 현재 리전의 국가(`current_country`) | `backend/app/services/derived_fields.py` | 모든 팩에 똑같이 적용 |
| 공통 필드의 한국어 이름 | `backend/app/core/constants.py` | 팩의 `field_labels` 가 우선 |

## 6. 화면 질문 자동 생성

화면은 시작할 때 팩 목록을 받아, 직접 쓴 질문이 없는 팩마다 `GET /api/v1/packs/{pack_id}/form` 으로 질문 목록을 받아 그립니다. 질문은 입력 스키마에서 이렇게 만들어집니다.

| 스키마 | 질문 |
|---|---|
| `type` 에 `boolean` 포함 | 예 / 아니오 버튼. `null` 이 허용되면 "잘 모르겠음" 추가(기본값) |
| `enum` 목록 있음 | 드롭다운 |
| 이름이 `_region` 으로 끝나는 문자열 | 리전 드롭다운 |
| 그 밖의 문자열 | 글자 입력칸 |

- 질문 이름은 규칙 파일의 `field_labels`, 공통 한국어 이름, 필드 이름 순으로 찾습니다. **`field_labels` 를 채우지 않으면 영어 필드 이름이 그대로 보이니** 질문으로 보일 항목은 이름을 적어 두세요. 도움말은 스키마의 `description` 입니다.
- `collected_fields`(클라우드 항목)는 "클라우드 설정" 단계, `manual_context_fields` 는 "법적·업무 확인" 단계에 들어가고, 한 단계에 8개씩 나뉩니다. AWS를 연결해 확인된 항목은 질문에서 빠집니다.
- 출발·도착 리전과 데이터 유형은 시나리오 화면에서 이미 묻기 때문에 질문에 다시 나오지 않습니다.
- 한계: 직접 쓴 질문처럼 "앞 질문에 예라고 답하면 다음 질문을 보여 주기" 같은 표시 조건은 없습니다. 모든 질문이 항상 보입니다.
- `tests/test_pack_form.py` 가 6개 팩 모두에 대해 자동 생성 질문만으로 평가까지 되는지, 모두 "잘 모르겠음"이면 허용이 나오지 않는지 확인합니다.
