import { toNullableBoolean } from "./workspace-runtime";
import type { FieldOption, JsonObject } from "./workspace-types";
import type {
  GuidedField,
  GuidedFormState,
  GuidedStep,
  PackFormDefinition,
  PackFormField,
  PackUiDefinition,
} from "./guided-pack-types";

// Asked on the scenario screen (Step 0) for every pack, so the generated
// steps do not ask them again. Their values still go into the request.
const INTRO_KEYS = new Set(["current_region", "target_region", "data_type"]);
const QUESTIONS_PER_STEP = 8;

const GENERATED_NOTE =
  "이 법제는 전용 질문 화면이 없어 입력 스키마에서 질문을 자동으로 만들었습니다. 질문 문구가 다듬어지지 않았을 수 있으니 각 항목의 도움말을 함께 확인하세요.";

function optionsFor(field: PackFormField, regionOptions: FieldOption[]): FieldOption[] {
  if (field.kind === "segmented") {
    return field.options;
  }
  if (field.kind === "region") {
    return regionOptions;
  }
  if (field.kind === "select") {
    return [{ value: "", label: "선택" }, ...field.options];
  }
  return [];
}

// A yes/no question that allows "잘 모르겠음" starts on that answer, so it is
// always answered; everything else must be filled in when the schema says so.
function isRequiredAnswer(field: PackFormField) {
  if (!field.required) {
    return false;
  }
  return !field.nullable || field.kind === "segmented" || field.kind === "text";
}

function toGuidedField(field: PackFormField, regionOptions: FieldOption[]): GuidedField {
  return {
    key: field.key,
    label: field.label,
    helper: field.helper || "스키마에 설명이 없는 항목입니다.",
    kind: field.kind === "region" ? "select" : field.kind,
    options: optionsFor(field, regionOptions),
    required: isRequiredAnswer(field),
  };
}

function chunk<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let index = 0; index < items.length; index += size) {
    chunks.push(items.slice(index, index + size));
  }
  return chunks;
}

function buildSteps(form: PackFormDefinition, regionOptions: FieldOption[]): GuidedStep[] {
  const asked = form.fields.filter((field) => !INTRO_KEYS.has(field.key));
  const groups: Array<{ id: string; title: string; description: string; fields: PackFormField[] }> = [
    {
      id: "cloud",
      title: "클라우드 설정",
      description: "AWS를 연결하면 확인된 항목은 자동으로 채워지고 질문에서 빠집니다.",
      fields: asked.filter((field) => field.source === "aws"),
    },
    {
      id: "policy",
      title: "법적·업무 확인",
      description: "모르는 항목은 잘 모르겠음으로 두면 결과에서 확인 과제로 안내합니다.",
      fields: asked.filter((field) => field.source === "policy"),
    },
  ];

  return groups.flatMap((group) => {
    const parts = chunk(group.fields, QUESTIONS_PER_STEP);
    return parts.map((fields, index) => ({
      id: parts.length > 1 ? `${group.id}-${index + 1}` : group.id,
      title: parts.length > 1 ? `${group.title} (${index + 1}/${parts.length})` : group.title,
      description: `${group.description} 자동 생성 질문입니다.`,
      fields: fields.map((field) => toGuidedField(field, regionOptions)),
    }));
  });
}

function payloadValue(field: PackFormField, raw: string | undefined) {
  const value = raw ?? "";
  if (field.kind === "segmented") {
    return toNullableBoolean(value);
  }
  if (!value) {
    return field.nullable ? null : "";
  }
  return value;
}

export function buildGeneratedPackUi(
  form: PackFormDefinition,
  regionOptions: FieldOption[],
): PackUiDefinition {
  const steps = buildSteps(form, regionOptions);
  const askedFields = steps.flatMap((step) => step.fields);

  const defaultState: GuidedFormState = {};
  for (const field of form.fields) {
    defaultState[field.key] = field.kind === "segmented" && field.nullable ? "unknown" : "";
  }

  return {
    id: form.pack_id,
    label: form.pack_name,
    subtitle: `${form.jurisdiction} · 자동 생성 질문`,
    storageKey: `border-checker-guided-generated-${form.pack_id}`,
    steps,
    defaultState,
    validate: (state) =>
      askedFields
        .filter((field) => field.required && !state[field.key])
        .map((field) => field.label),
    buildPayload: (state) => {
      const aws_data: JsonObject = {};
      const policy_data: JsonObject = {};
      for (const field of form.fields) {
        const target = field.source === "aws" ? aws_data : policy_data;
        target[field.key] = payloadValue(field, state[field.key]);
      }
      return { aws_data, policy_data };
    },
    buildAdvisoryNotes: () => [GENERATED_NOTE],
    buildSummaryRows: (state) => [
      { label: "법제", value: form.pack_name },
      {
        label: "리전 흐름",
        value:
          state.current_region && state.target_region
            ? `${state.current_region} -> ${state.target_region}`
            : "미선택",
      },
    ],
  };
}
