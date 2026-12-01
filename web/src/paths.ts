// Artifact path rules (spec, "Artifact paths"; port of cli/src/dpp/cli.py).
//
// The character and segment rules are the ones the schema patterns express
// (checked here in code, because the schema regular expressions are not
// guaranteed to run on every engine). NFC, the byte limits and the collision
// rule are verifier checks on top of that.

import { foldString, type FoldTable } from "./casefold";
import { isWellFormed } from "./json";

export const MAX_PATH_BYTES = 1024;
export const MAX_SEGMENT_BYTES = 255;

const DEVICE_NAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i;
const FORBIDDEN_CHARACTER = /[\u0000-\u001f\u007f\\:*?"<>|]/;

const encoder = new TextEncoder();

/** Rules that the schema patterns express. Returns a problem description, or null. */
export function pathSyntaxProblem(path: unknown): string | null {
  if (typeof path !== "string") return "path is not a string";
  if (!isWellFormed(path)) return "path is not valid Unicode (lone surrogate)";
  if (path.startsWith("/")) return "path starts with /";
  for (const segment of path.split("/")) {
    if (segment === "") return "path has an empty segment";
    if (segment === "." || segment === "..") return "path has a . or .. segment";
    const forbidden = FORBIDDEN_CHARACTER.exec(segment);
    if (forbidden !== null) {
      return `path contains a forbidden character (U+${forbidden[0].charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")})`;
    }
    const last = segment[segment.length - 1];
    if (last === "." || last === " ") return "a segment ends with a dot or a space";
    const beforeDot = segment.split(".")[0];
    if (DEVICE_NAME.test(beforeDot)) return `segment uses the Windows device name ${beforeDot}`;
  }
  return null;
}

/** Every verifier-side rule: syntax, NFC, byte lengths. Returns a problem, or null. */
export function pathProblem(path: unknown): string | null {
  const syntax = pathSyntaxProblem(path);
  if (syntax !== null) return syntax;
  const text = path as string;
  if (text.normalize("NFC") !== text) return "path is not NFC-normalized";
  if (encoder.encode(text).length > MAX_PATH_BYTES) {
    return `path longer than ${MAX_PATH_BYTES} bytes`;
  }
  if (text.split("/").some((segment) => encoder.encode(segment).length > MAX_SEGMENT_BYTES)) {
    return `path segment longer than ${MAX_SEGMENT_BYTES} bytes`;
  }
  return null;
}

/** The collision key: NFC(fold(NFC(path))), with full case folding (casefold-v1.json, "keys"). */
export function collisionKey(path: string, table: FoldTable): string {
  return foldString(path.normalize("NFC"), table).normalize("NFC");
}
