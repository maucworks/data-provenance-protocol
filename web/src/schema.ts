// JSON Schema validation of the two DPP manifest schemas (draft 2020-12).
//
// The validators are generated at build time from spec/*.json, the single
// source, by scripts/generate-validators.mjs (Ajv standalone mode). They
// contain no code generation at run time, so the page does not need
// 'unsafe-eval' in its Content Security Policy.
//
// Ajv does not enforce the timestamp rule; isValidTimestamp in formats.ts
// checks it as well.

import { collection, server } from "./generated/validators.js";
import { isValidTimestamp } from "./formats";

export const SERVER_SCHEMA_ID = "dpp/1.0";
export const COLLECTION_SCHEMA_ID = "dpp-collection/1.0";

const validators = new Map<string, typeof server>([
  [SERVER_SCHEMA_ID, server],
  [COLLECTION_SCHEMA_ID, collection],
]);

export function schemaIdOf(manifest: Record<string, unknown>): string | null {
  const id = manifest.schema;
  return typeof id === "string" && validators.has(id) ? id : null;
}

/** Returns null when valid, otherwise a short description of the first problem. */
export function validateManifestSchema(manifest: Record<string, unknown>): string | null {
  const id = schemaIdOf(manifest);
  if (id === null) {
    return `unknown schema identifier ${JSON.stringify(manifest.schema)}`;
  }
  const validate = validators.get(id)!;
  if (!validate(manifest)) {
    const error = validate.errors?.[0];
    const where = error?.instancePath || "/";
    return `${where} ${error?.message ?? "does not match the schema"}`;
  }
  if (!isValidTimestamp(manifest.created)) {
    return "/created is not a valid DPP timestamp (YYYY-MM-DDTHH:MM:SSZ)";
  }
  const sources = manifest.sources;
  if (Array.isArray(sources)) {
    for (const [index, source] of sources.entries()) {
      if (!isValidTimestamp((source as { fetch_time?: unknown }).fetch_time)) {
        return `/sources/${index}/fetch_time is not a valid DPP timestamp (YYYY-MM-DDTHH:MM:SSZ)`;
      }
    }
  }
  return null;
}
