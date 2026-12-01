import { describe, expect, it } from "vitest";
import { isValidField, type FormatField, isLeapYear, isStrictBase64 } from "../src/formats";
import { readVector } from "./helpers";

interface FormatVector {
  field: FormatField;
  valid: boolean;
  value: unknown;
}

const fixture = readVector<{ vectors: FormatVector[] }>("formats-v1.json");

describe("formats-v1.json: every accept and reject vector", () => {
  it.each(fixture.vectors.map((v, i) => [`${i} ${v.field} valid=${v.valid} ${JSON.stringify(v.value)}`, v] as const))(
    "%s",
    (_name, vector) => {
      expect(isValidField(vector.field, vector.value)).toBe(vector.valid);
    },
  );
});

describe("formats: leap years and calendar", () => {
  it.each([
    [1900, false],
    [2000, true],
    [2024, true],
    [2026, false],
    [2100, false],
    [2400, true],
  ])("isLeapYear(%i) is %s", (year, expected) => {
    expect(isLeapYear(year)).toBe(expected);
  });
  it("accepts 29 February in a leap year and rejects it otherwise", () => {
    expect(isValidField("created", "2028-02-29T00:00:00Z")).toBe(true);
    expect(isValidField("created", "2100-02-29T00:00:00Z")).toBe(false);
  });
  it("rejects 31 in a 30-day month", () => {
    expect(isValidField("created", "2026-06-31T00:00:00Z")).toBe(false);
  });
});

describe("formats: strict base64", () => {
  it.each([
    ["c2lnbmF0dXJl", true],
    ["Zm9v", true],
    ["Zm9vYg==", true],
    ["Zm9vYmE=", true],
    ["Zm9v\n", false],
    ["Zm9", false],
    ["Zm9vYg=", false],
    ["Zm9*", false],
    ["", true],
    [42, false],
  ])("%j is %s", (value, expected) => {
    expect(isStrictBase64(value)).toBe(expected);
  });
});
