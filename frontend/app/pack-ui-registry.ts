import { PACK_UI_DEFINITIONS } from "./guided-pack-config";
import { buildGeneratedPackUi } from "./guided-pack-generated";
import type { PackFormDefinition, PackUiDefinition } from "./guided-pack-types";
import type { FieldOption } from "./workspace-types";

// Screens for every pack the UI can show: the five hand-written ones from
// guided-pack-config.ts, plus packs registered at start-up from questions the
// backend generated (GET /api/v1/packs/{pack_id}/form). Registration happens
// once while the page boots, before the user picks anything.

const definitions: Record<string, PackUiDefinition> = { ...PACK_UI_DEFINITIONS };

// The cloud layer uses provider-neutral names; some packs name the same fact
// differently. Generated packs bring their own map from the schema.
const cloudFieldMaps: Record<string, Record<string, string>> = {
  taiwan: {
    contains_sensitive_data: "contains_article6_sensitive_data",
    uses_processor: "uses_commissioned_processor",
  },
};

const generatedRegionToPack: Record<string, string> = {};

export const HAND_WRITTEN_PACK_IDS = Object.keys(PACK_UI_DEFINITIONS);

export function hasPackUi(packId: string) {
  return packId in definitions;
}

export function getPackUi(packId: string): PackUiDefinition {
  return definitions[packId] ?? definitions.gdpr;
}

export function listPackIds(): string[] {
  return Object.keys(definitions);
}

export function cloudFieldMapFor(packId: string): Record<string, string> {
  return cloudFieldMaps[packId] ?? {};
}

export function registerGeneratedPack(form: PackFormDefinition, regionOptions: FieldOption[]) {
  if (form.pack_id in PACK_UI_DEFINITIONS) {
    return;
  }
  definitions[form.pack_id] = buildGeneratedPackUi(form, regionOptions);
  cloudFieldMaps[form.pack_id] = form.cloud_fact_aliases;
  for (const region of form.regions) {
    if (!(region in generatedRegionToPack)) {
      generatedRegionToPack[region] = form.pack_id;
    }
  }
}

// Sender law for a region. The five original packs keep their hand-written
// mapping; other regions fall back to the countries a pack lists in its
// manifest.json.
export function detectPackForRegion(region: string): string | null {
  if (!region) {
    return null;
  }
  if (region.startsWith("eu-")) {
    return "gdpr";
  }
  if (region === "ap-northeast-2") {
    return "korea_pipa";
  }
  if (["sa-riyadh-dc", "sa-jeddah-dc", "sa-dammam-dc"].includes(region)) {
    return "saudi_pdpl";
  }
  if (region === "tw-taipei-dc") {
    return "taiwan";
  }
  if (["sa-east-1", "br-sao-paulo-dc"].includes(region)) {
    return "lgpd";
  }
  return generatedRegionToPack[region] ?? null;
}
