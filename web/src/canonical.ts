// RFC 8785 (JSON Canonicalization Scheme) and the DPP manifest_id.
//
// Strings are escaped with ECMAScript JSON.stringify, which is what RFC 8785
// prescribes. Object keys are sorted by UTF-16 code units, which is the
// default order of Array.prototype.sort on strings. Numbers are written with
// Number.prototype.toString. The DPP restrictions on input (integer range,
// duplicate keys, lone surrogates) are enforced by parseStrictJson; this
// module still refuses lone surrogates and non-finite numbers, because it
// can be called with values that did not come from the strict parser.

import { isWellFormed } from "./json";

export class CanonicalizationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CanonicalizationError";
  }
}

export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new CanonicalizationError("non-finite number");
      return String(value);
    case "string":
      if (!isWellFormed(value)) throw new CanonicalizationError("lone surrogate in string");
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        return "[" + value.map((item) => canonicalize(item)).join(",") + "]";
      }
      const record = value as Record<string, unknown>;
      const members = Object.keys(record)
        .sort()
        .map((key) => {
          if (!isWellFormed(key)) throw new CanonicalizationError("lone surrogate in key");
          return JSON.stringify(key) + ":" + canonicalize(record[key]);
        });
      return "{" + members.join(",") + "}";
    }
    default:
      throw new CanonicalizationError(`unsupported value of type ${typeof value}`);
  }
}

/** The canonical manifest: the top-level signature and manifest_id are removed. */
export function canonicalManifest(manifest: Record<string, unknown>): string {
  const body: Record<string, unknown> = {};
  for (const key of Object.keys(manifest)) {
    if (key !== "signature" && key !== "manifest_id") body[key] = manifest[key];
  }
  return canonicalize(body);
}

export function toHex(buffer: ArrayBuffer): string {
  return [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** manifest_id = "urn:sha256:" + hex(SHA-256(UTF-8 bytes of the canonical manifest)). */
export async function computeManifestId(manifest: Record<string, unknown>): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalManifest(manifest));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return `urn:sha256:${toHex(digest)}`;
}
