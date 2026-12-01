// Full Unicode case folding (CaseFolding.txt statuses C and F) for the path
// collision rule (spec, "Artifact paths"; S1 in the review).
//
// Source, in order of preference:
//   1. spec/testvectors/casefold-*.json, the map generated from the data file
//      by spec/testvectors/generate_casefold.py,
//   2. spec/testvectors/CaseFolding-*.txt, the official Unicode file.
// Both are read at build time through import.meta.glob, so no request is
// made in the browser. If neither file is present, the table is empty and
// the collision check reports "unverifiable" instead of guessing.

export type FoldTable = ReadonlyMap<string, string>;

export interface FoldSource {
  readonly name: string;
  readonly table: FoldTable;
}

const jsonFiles = import.meta.glob("../../spec/testvectors/casefold-*.json", {
  eager: true,
  import: "default",
}) as Record<string, unknown>;

const textFiles = import.meta.glob("../../spec/testvectors/CaseFolding-*.txt", {
  eager: true,
  query: "?raw",
  import: "default",
}) as Record<string, string>;

const HEX_CODE_POINT = /^(?:U\+)?([0-9A-Fa-f]{1,6})$/;

function codePointOf(hex: string): string {
  const match = HEX_CODE_POINT.exec(hex.trim());
  if (match === null) throw new Error(`invalid code point ${JSON.stringify(hex)}`);
  return String.fromCodePoint(Number.parseInt(match[1], 16));
}

function mappingOf(hexList: string): string {
  return hexList
    .trim()
    .split(/\s+/)
    .map(codePointOf)
    .join("");
}

/** Parses the official CaseFolding.txt; keeps statuses C and F only. */
export function parseCaseFoldingText(text: string): FoldTable {
  const table = new Map<string, string>();
  for (const rawLine of text.split("\n")) {
    const line = rawLine.split("#")[0].trim();
    if (line === "") continue;
    const fields = line.split(";").map((field) => field.trim());
    if (fields.length < 3) throw new Error(`malformed CaseFolding line: ${rawLine}`);
    const [code, status, mapping] = fields;
    if (status !== "C" && status !== "F") continue;
    table.set(codePointOf(code), mappingOf(mapping));
  }
  return table;
}

/**
 * Parses casefold-15.0.0.json (generated from CaseFolding.txt by
 * spec/testvectors/generate_casefold.py): { "full": { "HEX": ["HEX", ...] } }.
 */
export function parseCaseFoldingJson(json: unknown): FoldTable {
  const full = (json as { full?: unknown } | null)?.full;
  if (full === null || typeof full !== "object" || Array.isArray(full)) {
    throw new Error('case-folding JSON has no "full" object');
  }
  const table = new Map<string, string>();
  for (const [code, mapping] of Object.entries(full as Record<string, unknown>)) {
    if (!Array.isArray(mapping) || !mapping.every((cp) => typeof cp === "string")) {
      throw new Error(`case-folding mapping for ${code} is not an array of code points`);
    }
    table.set(codePointOf(code), mappingOf(mapping.join(" ")));
  }
  return table;
}

export function foldString(text: string, table: FoldTable): string {
  let out = "";
  for (const ch of text) out += table.get(ch) ?? ch;
  return out;
}

function loadDefault(): FoldSource {
  const jsonNames = Object.keys(jsonFiles);
  if (jsonNames.length > 0) {
    return { name: jsonNames[0].split("/").pop() ?? "", table: parseCaseFoldingJson(jsonFiles[jsonNames[0]]) };
  }
  const textNames = Object.keys(textFiles);
  if (textNames.length > 0) {
    return { name: textNames[0].split("/").pop() ?? "", table: parseCaseFoldingText(textFiles[textNames[0]]) };
  }
  return { name: "none", table: new Map() };
}

export const defaultFoldSource: FoldSource = loadDefault();
