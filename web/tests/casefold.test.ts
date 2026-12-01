import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  defaultFoldSource,
  foldString,
  parseCaseFoldingJson,
  parseCaseFoldingText,
} from "../src/casefold";
import { collisionKey } from "../src/paths";
import { readVector, vectorsDir } from "./helpers";

const text = readFileSync(join(vectorsDir, "CaseFolding-15.0.0.txt"), "utf8");
const jsonMap = readVector("casefold-15.0.0.json");
const folding = readVector<{
  keys: { path: string; key: string[] }[];
  pairs: { a: string; b: string; collide: boolean }[];
}>("casefold-v1.json");

const hexOf = (s: string) => [...s].map((ch) => ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0"));

describe("casefold-v1.json: path keys", () => {
  it.each(folding.keys.map((v) => [v.path, v] as const))("key(%j)", (path, vector) => {
    expect(hexOf(collisionKey(path, defaultFoldSource.table))).toEqual(vector.key);
  });
});

describe("casefold-v1.json: collision pairs", () => {
  it.each(folding.pairs.map((v, i) => [`${i} ${JSON.stringify(v.a)} / ${JSON.stringify(v.b)}`, v] as const))(
    "%s",
    (_name, pair) => {
      const table = defaultFoldSource.table;
      expect(collisionKey(pair.a, table) === collisionKey(pair.b, table)).toBe(pair.collide);
    },
  );
});

describe("casefold-15.0.0.json and CaseFolding-15.0.0.txt", () => {
  it("are the same mapping", () => {
    const fromJson = parseCaseFoldingJson(jsonMap);
    const fromText = parseCaseFoldingText(text);
    expect(fromJson.size).toBe(fromText.size);
    expect([...fromJson.entries()].sort()).toEqual([...fromText.entries()].sort());
  });

  it("has the 1530 entries of statuses C and F", () => {
    expect(parseCaseFoldingJson(jsonMap).size).toBe(1530);
  });

  it("uses the JSON map as the default source", () => {
    expect(defaultFoldSource.name).toBe("casefold-15.0.0.json");
  });
});

describe("case folding behaviour", () => {
  const table = parseCaseFoldingJson(jsonMap);

  it("folds sharp s to ss (full folding, status F)", () => {
    expect(foldString("stra\u00dfe", table)).toBe("strasse");
  });
  it("folds capital sharp s to ss", () => {
    expect(foldString("\u1E9E", table)).toBe("ss");
  });
  it("folds Greek final sigma to sigma", () => {
    expect(foldString("\u03C2", table)).toBe("\u03C3");
  });
  it("leaves the dotless i unchanged (status T is not used)", () => {
    expect(foldString("\u0131", table)).toBe("\u0131");
  });
  it("treats STRASSE and straße as one collision key", () => {
    expect(collisionKey("STRASSE/x", table)).toBe(collisionKey("stra\u00dfe/x", table));
  });
});

describe("parseCaseFoldingJson: rejects other shapes", () => {
  it("requires a full object", () => {
    expect(() => parseCaseFoldingJson({})).toThrow(/no "full" object/);
  });
  it("requires arrays of code points", () => {
    expect(() => parseCaseFoldingJson({ full: { "0041": "0061" } })).toThrow(/not an array/);
  });
  it("rejects a malformed code point", () => {
    expect(() => parseCaseFoldingJson({ full: { zz: ["0061"] } })).toThrow(/invalid code point/);
  });
});
