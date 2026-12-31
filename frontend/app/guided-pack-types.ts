import type { FieldOption, JsonObject } from "./workspace-types";

export type GuidedFormState = Record<string, string>;

export type GuidedField = {
  key: string;
  label: string;
  helper: string;
  tooltip?: string;
  kind: "select" | "segmented" | "text";
  options: FieldOption[];
  required?: boolean;
  visibleIf?: (state: GuidedFormState) => boolean;
};

export type GuidedStep = {
  id: string;
  title: string;
  description: string;
  fields: GuidedField[];
};

export type PackUiDefinition = {
  id: string;
  label: string;
  subtitle: string;
  storageKey: string;
  steps: GuidedStep[];
  defaultState: GuidedFormState;
  validate: (state: GuidedFormState) => string[];
  buildPayload: (state: GuidedFormState) => {
    aws_data: JsonObject;
    policy_data: JsonObject;
  };
  buildAdvisoryNotes: (state: GuidedFormState) => string[];
  buildSummaryRows: (state: GuidedFormState) => Array<{
    label: string;
    value: string;
  }>;
};

// Questions the backend generates from a pack's input schema
// (GET /api/v1/packs/{pack_id}/form), for packs without a hand-written screen.
export type PackFormField = {
  key: string;
  label: string;
  helper: string;
  kind: "segmented" | "select" | "region" | "text";
  options: FieldOption[];
  required: boolean;
  nullable: boolean;
  source: "aws" | "policy";
};

export type PackFormDefinition = {
  pack_id: string;
  pack_name: string;
  jurisdiction: string;
  description: string;
  countries: string[];
  regions: string[];
  cloud_fact_aliases: Record<string, string>;
  fields: PackFormField[];
};
