import { describe, expect, it } from "vitest";
import { canonicalize, canonicalManifest, computeManifestId } from "../src/canonical";
import { parseStrictJson } from "../src/json";
import { readVector } from "./helpers";

interface ScalarVector {
  id: string;
  doc: unknown;
  canonical: string;
  manifest_id: string;
}

interface ManifestVector {
  id: string;
  manifest: Record<string, unknown>;
  canonical: string;
  manifest_id: string;
}

const fixture = readVector<{ vectors: ScalarVector[]; manifest_vectors: ManifestVector[] }>(
  "canonicalization-v1.json",
);

describe("canonicalization-v1.json: vectors (serialize doc, then SHA-256)", () => {
  it.each(fixture.vectors.map((v) => [v.id, v] as const))("%s", async (_id, vector) => {
    const doc = JSON.parse(JSON.stringify(vector.doc)) as Record<string, unknown>;
    expect(canonicalize(doc)).toBe(vector.canonical);
    expect(await computeManifestId(doc)).toBe(vector.manifest_id);
  });
});

describe("canonicalization-v1.json: manifest_vectors (signature and manifest_id removed first)", () => {
  it.each(fixture.manifest_vectors.map((v) => [v.id, v] as const))("%s", async (_id, vector) => {
    const manifest = JSON.parse(JSON.stringify(vector.manifest)) as Record<string, unknown>;
    expect(canonicalManifest(manifest)).toBe(vector.canonical);
    expect(await computeManifestId(manifest)).toBe(vector.manifest_id);
  });
});

describe("canonicalization: strict-parser inputs of the vectors", () => {
  it.each(fixture.vectors.map((v) => [v.id, v] as const))("%s parses strictly to the same canonical form", async (_id, vector) => {
    const text = JSON.stringify(vector.doc);
    const parsed = parseStrictJson(text);
    expect(canonicalize(parsed)).toBe(vector.canonical);
    expect(await computeManifestId(parsed as Record<string, unknown>)).toBe(vector.manifest_id);
  });
});

describe("canonicalize: rules beyond the vectors", () => {
  it("writes -0 as 0", () => {
    expect(canonicalize(-0)).toBe("0");
  });
  it("rejects NaN and infinity", () => {
    expect(() => canonicalize(Number.NaN)).toThrow(/non-finite/);
    expect(() => canonicalize(Number.POSITIVE_INFINITY)).toThrow(/non-finite/);
  });
  it("rejects a lone surrogate in a string", () => {
    expect(() => canonicalize("\ud800")).toThrow(/lone surrogate/);
  });
  it("rejects a lone surrogate in a key", () => {
    expect(() => canonicalize({ "\udc00": 1 })).toThrow(/lone surrogate/);
  });
  it("rejects undefined", () => {
    expect(() => canonicalize({ a: undefined })).toThrow(/unsupported/);
  });
  it("writes integers at the safe limit without exponent", () => {
    expect(canonicalize(9007199254740991)).toBe("9007199254740991");
  });
  it("sorts keys by UTF-16 code units, not by code points", () => {
    expect(canonicalize({ "\u{1F600}": 1, "\uFB33": 2 })).toBe('{"\u{1F600}":1,"\uFB33":2}');
  });
  it("does not escape the forward slash or U+2028", () => {
    expect(canonicalize({ s: "/\u2028" })).toBe('{"s":"/\u2028"}');
  });
  it("manifest_id ignores signature and manifest_id, but not signed_by", async () => {
    const base = { schema: "dpp/1.0", created: "2026-09-01T10:00:00Z", signed_by: "A" };
    const a = await computeManifestId({ ...base, signature: { x: 1 }, manifest_id: "urn:sha256:00" });
    const b = await computeManifestId(base);
    const c = await computeManifestId({ ...base, signed_by: "B" });
    expect(a).toBe(b);
    expect(c).not.toBe(b);
  });
});
