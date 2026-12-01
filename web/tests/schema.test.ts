import { describe, expect, it } from "vitest";
import { validateManifestSchema } from "../src/schema";
import { readExample } from "./helpers";

const base = () =>
  JSON.parse(readExample("server-side-manifest.json")) as Record<string, unknown>;

describe("validateManifestSchema", () => {
  it("accepts the server-side example", () => {
    expect(validateManifestSchema(base())).toBeNull();
  });

  it("rejects an unknown schema identifier", () => {
    expect(validateManifestSchema({ ...base(), schema: "dpp/9.9" })).toMatch(/unknown schema/);
  });

  it("rejects a timestamp with an offset", () => {
    expect(validateManifestSchema({ ...base(), created: "2026-09-01T12:00:00+02:00" })).toMatch(/created/);
  });

  it("rejects 29 February in a non-leap year (the schema pattern alone accepts it)", () => {
    expect(validateManifestSchema({ ...base(), created: "2026-02-29T10:00:00Z" })).toMatch(/created/);
  });

  it("rejects a leap-second value", () => {
    expect(validateManifestSchema({ ...base(), created: "2026-09-01T10:00:60Z" })).not.toBeNull();
  });

  it("rejects a non-integer size", () => {
    const manifest = base() as { artifacts: { size: number }[] };
    manifest.artifacts[0].size = 1.5;
    expect(validateManifestSchema(manifest)).not.toBeNull();
  });

  it("rejects an empty artifact list", () => {
    expect(validateManifestSchema({ ...base(), artifacts: [] })).not.toBeNull();
  });

  it("rejects an array signature", () => {
    expect(validateManifestSchema({ ...base(), signature: [base().signature] })).not.toBeNull();
  });

  it("rejects an unknown signature backend", () => {
    const sig = { backend: "unknown", key_id: "a".repeat(40), value: "Zm9v" };
    expect(validateManifestSchema({ ...base(), signature: sig })).not.toBeNull();
  });

  it("rejects a GPG key_id that is not a fingerprint", () => {
    const sig = { backend: "gpg", key_id: "0x" + "a".repeat(38), value: "Zm9v" };
    expect(validateManifestSchema({ ...base(), signature: sig })).not.toBeNull();
  });

  it("rejects a PKCS#7 key_id of 40 characters", () => {
    const sig = { backend: "pkcs7", key_id: "a".repeat(40), value: "Zm9v" };
    expect(validateManifestSchema({ ...base(), signature: sig })).not.toBeNull();
  });

  it("rejects a path with a Windows device name", () => {
    const manifest = base() as { artifacts: { path: string }[] };
    manifest.artifacts[0].path = "con.txt";
    expect(validateManifestSchema(manifest)).not.toBeNull();
  });

  it("accepts the collection example with fetch_time checked", () => {
    const collection = JSON.parse(readExample("collection-manifest.json")) as Record<string, unknown>;
    expect(validateManifestSchema(collection)).toBeNull();
  });

  it("rejects a collection source fetch_time with an offset", () => {
    const collection = JSON.parse(readExample("collection-manifest.json")) as {
      sources: { fetch_time: string }[];
    };
    collection.sources[0].fetch_time = "2026-06-23T12:00:02+02:00";
    expect(validateManifestSchema(collection)).toMatch(/fetch_time/);
  });
});
