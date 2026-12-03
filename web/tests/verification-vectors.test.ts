import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseCaseFoldingText } from "../src/casefold";
import { verifyDelivery, type DeliveryInput } from "../src/verify";
import { fileOf, readVector, vectorsDir } from "./helpers";
import { join } from "node:path";

const table = parseCaseFoldingText(readFileSync(join(vectorsDir, "CaseFolding-15.0.0.txt"), "utf8"));

interface VectorExpect {
  outcome: string;
  checks: Array<[string, string]>;
}

interface Vector {
  id: string;
  description: string;
  manifest: unknown;
  files: Record<string, string>;
  supply: string[];
  inputs: Record<string, unknown>;
  expect_cli: VectorExpect;
  expect_web: VectorExpect;
}

const doc = readVector<{ vectors: Vector[] }>("verification-v1.json");

function deliveryOf(vector: Vector): DeliveryInput {
  return {
    manifest: fileOf(JSON.stringify(vector.manifest), "manifest.json"),
    files: vector.supply.map((name) => fileOf(vector.files[name] ?? "", name)),
    predecessors: [],
  };
}

describe("verification vectors (web)", () => {
  it("covers at least 15 vectors", () => {
    expect(doc.vectors.length).toBeGreaterThanOrEqual(15);
  });

  for (const vector of doc.vectors) {
    it(vector.id, async () => {
      const report = await verifyDelivery(deliveryOf(vector), table);
      expect(report.outcome).toBe(vector.expect_web.outcome);
      const actual = report.checks.map((c) => [c.id, c.outcome] as [string, string]);
      expect(actual).toEqual(vector.expect_web.checks);
    });
  }
});
