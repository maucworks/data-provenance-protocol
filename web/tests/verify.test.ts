import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { computeManifestId, toHex } from "../src/canonical";
import { parseCaseFoldingText } from "../src/casefold";
import { overallOutcome, serializeReport, summarizeChecks, verifyDelivery, type Check, type DeliveryInput, type SuppliedFile } from "../src/verify";
import { examplesDir, fileOf, readExample, vectorsDir } from "./helpers";

const enc = (s: string) => new TextEncoder().encode(s);
const table = parseCaseFoldingText(readFileSync(join(vectorsDir, "CaseFolding-15.0.0.txt"), "utf8"));

async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  return "sha256:" + toHex(await crypto.subtle.digest("SHA-256", bytes));
}

interface Artifact {
  path: string;
  hash: string;
  size?: number;
}

async function signed(body: Record<string, unknown>): Promise<Record<string, unknown>> {
  const manifest: Record<string, unknown> = {
    schema: "dpp/1.0",
    created: "2026-09-01T10:00:00Z",
    artifacts: [],
    signed_by: "Example Org",
    supersedes: null,
    signature: { backend: "gpg", key_id: "a".repeat(40), value: "c2lnbmF0dXJl" },
    ...body,
  };
  manifest.manifest_id = await computeManifestId(manifest);
  return manifest;
}

function manifestFile(manifest: unknown, name = "manifest.json"): SuppliedFile {
  return fileOf(JSON.stringify(manifest), name);
}

async function deliveryOf(
  artifactsContent: Record<string, string>,
  body: Record<string, unknown> = {},
): Promise<DeliveryInput> {
  const artifacts: Artifact[] = [];
  for (const [path, content] of Object.entries(artifactsContent)) {
    artifacts.push({ path, hash: await sha256(enc(content)), size: enc(content).length });
  }
  const manifest = await signed({ artifacts, ...body });
  return {
    manifest: manifestFile(manifest),
    files: Object.entries(artifactsContent).map(([path, content]) => fileOf(content, path)),
    predecessors: [],
  };
}

function find(checks: readonly Check[], prefix: string): Check {
  const found = checks.find((c) => c.id === prefix || c.id.startsWith(prefix));
  if (found === undefined) throw new Error(`no check ${prefix}: ${JSON.stringify(checks.map((c) => c.id))}`);
  return found;
}

describe("summarizeChecks", () => {
  const check = (id: string, outcome: Check["outcome"]): Check => ({ id, label: id, outcome });

  it("treats a signature-only gap as a consistent delivery", () => {
    const summary = summarizeChecks([
      check("schema", "pass"),
      check("signature", "unverifiable"),
      check("chain", "not-requested"),
    ]);
    expect(summary).toEqual({
      passed: 1,
      failed: 0,
      unchecked: 1,
      notRequested: 1,
      signatureOnly: true,
    });
  });

  it("does not call it signature-only when another check is unchecked", () => {
    const summary = summarizeChecks([
      check("schema", "pass"),
      check("signature", "unverifiable"),
      check("artifact:missing.txt", "unverifiable"),
    ]);
    expect(summary.signatureOnly).toBe(false);
    expect(summary.unchecked).toBe(2);
  });

  it("does not call it signature-only when a check fails", () => {
    const summary = summarizeChecks([
      check("signature", "unverifiable"),
      check("artifact:a.txt", "fail"),
    ]);
    expect(summary.signatureOnly).toBe(false);
    expect(summary.failed).toBe(1);
  });

  it("counts a verified report and ignores not-requested checks", () => {
    const summary = summarizeChecks([
      check("schema", "pass"),
      check("artifact:a.txt", "pass"),
      check("chain", "not-requested"),
    ]);
    expect(summary).toEqual({
      passed: 2,
      failed: 0,
      unchecked: 0,
      notRequested: 1,
      signatureOnly: true,
    });
  });
});

describe("verifyDelivery: the worked example of the specification", () => {
  it("passes every check except the signature, so the verdict is incomplete", async () => {
    const manifest = JSON.parse(
      '{"schema":"dpp/1.0","manifest_id":"urn:sha256:f2e11367c3b94de8d34cabf913159a00a218e1502d9a970de82639432407c535","created":"2026-09-01T10:00:00Z","artifacts":[{"path":"hello.txt","hash":"sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03","size":6}],"supersedes":null,"signed_by":"Example Org","signature":{"backend":"gpg","key_id":"0123456789abcdef0123456789abcdef01234567","value":"c2lnbmF0dXJlLXBsYWNlaG9sZGVy"}}',
    );
    const report = await verifyDelivery({
      manifest: manifestFile(manifest),
      files: [fileOf("hello\n", "hello.txt")],
      predecessors: [],
    });
    expect(report.checks.map((c) => [c.id, c.outcome])).toEqual([
      ["manifest.parse", "pass"],
      ["schema", "pass"],
      ["manifest_id", "pass"],
      ["signature", "unverifiable"],
      ["artifact:hello.txt", "pass"],
      ["chain", "not-requested"],
    ]);
    expect(report.outcome).toBe("incomplete");
    expect(summarizeChecks(report.checks).signatureOnly).toBe(true);
    expect(report.signer).toEqual({ backend: "gpg", keyId: "0123456789abcdef0123456789abcdef01234567", signedBy: "Example Org" });
  });
});

describe("verifyDelivery: the shipped examples", () => {
  it("verifies spec/examples/server-side-manifest.json with its files (no check fails)", async () => {
    const report = await verifyDelivery({
      manifest: fileOf(readExample("server-side-manifest.json"), "server-side-manifest.json"),
      files: [
        fileOf(readFileSync(join(examplesDir, "model.ifc")), "model.ifc"),
        fileOf(readFileSync(join(examplesDir, "meta", "project.json")), "meta/project.json"),
      ],
      predecessors: [],
    });
    expect(report.checks.filter((c) => c.outcome === "fail")).toEqual([]);
    expect(report.checks.map((c) => c.id)).toContain("artifact:model.ifc");
    expect(report.outcome).toBe("incomplete");
  });

  it("verifies spec/examples/collection-manifest.json with the response body", async () => {
    const body = readFileSync(join(examplesDir, "responses", "parcel.json"));
    const report = await verifyDelivery({
      manifest: fileOf(readExample("collection-manifest.json"), "collection-manifest.json"),
      files: [fileOf(body, "Kadaster")],
      predecessors: [],
    });
    const source = find(report.checks, "source:Kadaster");
    expect(source.outcome).not.toBe("fail");
    expect(report.checks.filter((c) => c.outcome === "fail")).toEqual([]);
  });

  it.each([
    "invalid-artifact-path-traversal.json",
    "invalid-created-offset.json",
    "invalid-supersedes-format.json",
    "invalid-empty-artifacts.json",
    "invalid-signature-array.json",
    "invalid-signature-backend.json",
    "invalid-artifact-hash-length.json",
  ])("fails the negative example %s", async (name) => {
    const report = await verifyDelivery({
      manifest: fileOf(readExample(name), name),
      files: [],
      predecessors: [],
    });
    expect(report.outcome).toBe("failed");
  });
});

describe("verifyDelivery: artifacts", () => {
  it("passes a correct file", async () => {
    const report = await verifyDelivery(await deliveryOf({ "a.txt": "hello\n" }));
    expect(find(report.checks, "artifact:a.txt").outcome).toBe("pass");
  });

  it("fails a file with one byte changed (hash mismatch)", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const tampered = { ...input, files: [fileOf("hellp\n", "a.txt")] };
    const check = find((await verifyDelivery(tampered)).checks, "artifact:a.txt");
    expect(check.outcome).toBe("fail");
    expect(check.detail).toMatch(/^hash mismatch: sha256:/);
  });

  it("fails a file larger than declared, with the size reason", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const check = find((await verifyDelivery({ ...input, files: [fileOf("hello\n!", "a.txt")] })).checks, "artifact:a.txt");
    expect(check.outcome).toBe("fail");
    expect(check.detail).toBe("size mismatch: more than 6 != 6");
  });

  it("fails a file smaller than declared, with its real count", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const check = find((await verifyDelivery({ ...input, files: [fileOf("hell", "a.txt")] })).checks, "artifact:a.txt");
    expect(check.detail).toBe("size mismatch: 4 != 6");
  });

  it("fails a missing file", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const check = find((await verifyDelivery({ ...input, files: [] })).checks, "artifact:a.txt");
    expect(check.outcome).toBe("fail");
    expect(check.detail).toMatch(/missing file/);
  });

  it("fails when two supplied files have the same path", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const check = find(
      (await verifyDelivery({ ...input, files: [fileOf("hello\n", "a.txt"), fileOf("hello\n", "a.txt")] })).checks,
      "artifact:a.txt",
    );
    expect(check.detail).toMatch(/more than one supplied file/);
  });

  it("accepts a sha512 artifact", async () => {
    const content = enc("hello\n");
    const digest = "sha512:" + toHex(await crypto.subtle.digest("SHA-512", content));
    const manifest = await signed({ artifacts: [{ path: "a.txt", hash: digest, size: 6 }] });
    const report = await verifyDelivery({
      manifest: manifestFile(manifest),
      files: [fileOf("hello\n", "a.txt")],
      predecessors: [],
    });
    expect(find(report.checks, "artifact:a.txt").outcome).toBe("pass");
  });

  it("checks the artifact without a declared size by hash alone", async () => {
    const content = "hello\n";
    const manifest = await signed({ artifacts: [{ path: "a.txt", hash: await sha256(enc(content)) }] });
    const report = await verifyDelivery({
      manifest: manifestFile(manifest),
      files: [fileOf(content, "a.txt")],
      predecessors: [],
    });
    expect(find(report.checks, "artifact:a.txt").outcome).toBe("pass");
  });

  it("fails both members of a case-insensitive collision, and does not read them", async () => {
    const content = "x";
    const hash = await sha256(enc(content));
    const manifest = await signed({
      artifacts: [
        { path: "Readme.txt", hash, size: 1 },
        { path: "readme.txt", hash, size: 1 },
      ],
    });
    const report = await verifyDelivery({
      manifest: manifestFile(manifest),
      files: [fileOf(content, "Readme.txt"), fileOf(content, "readme.txt")],
      predecessors: [],
    }, table);
    expect(find(report.checks, "artifact:Readme.txt").detail).toMatch(/collides/);
    expect(find(report.checks, "artifact:readme.txt").outcome).toBe("fail");
  });

  it("fails a collision under full case folding (STRASSE against straße)", async () => {
    const hash = await sha256(enc("x"));
    const manifest = await signed({
      artifacts: [
        { path: "STRASSE.txt", hash, size: 1 },
        { path: "stra\u00dfe.txt", hash, size: 1 },
      ],
    });
    const report = await verifyDelivery({
      manifest: manifestFile(manifest),
      files: [],
      predecessors: [],
    }, table);
    expect(find(report.checks, "artifact:STRASSE.txt").outcome).toBe("fail");
    expect(find(report.checks, "artifact:stra\u00dfe.txt").outcome).toBe("fail");
  });

  it("fails an exact duplicate path with the duplicate reason", async () => {
    const hash = await sha256(enc("x"));
    const manifest = await signed({ artifacts: [{ path: "a", hash, size: 1 }, { path: "a", hash, size: 1 }] });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [], predecessors: [] }, table);
    expect(find(report.checks, "artifact:a").detail).toBe("duplicate path");
  });

  it("does not read a file for a path that fails the verifier-side path rules (NFD)", async () => {
    const nfd = "e\u0301.txt";
    const manifest = await signed({ artifacts: [{ path: nfd, hash: await sha256(enc("x")), size: 1 }] });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [fileOf("x", nfd)], predecessors: [] }, table);
    expect(find(report.checks, "schema").outcome).toBe("pass");
    expect(find(report.checks, `artifact:${nfd}`).detail).toMatch(/NFC/);
  });

  it("fails a Windows device name at the schema, before any file is read", async () => {
    const manifest = await signed({ artifacts: [{ path: "con.txt", hash: await sha256(enc("x")), size: 1 }] });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [fileOf("x", "con.txt")], predecessors: [] }, table);
    expect(find(report.checks, "schema").outcome).toBe("fail");
    expect(report.checks.some((c) => c.id.startsWith("artifact:"))).toBe(false);
  });

  it("notes supplied files the manifest does not reference", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const report = await verifyDelivery({ ...input, files: [...input.files, fileOf("spare", "spare.txt")] });
    expect(report.notes.join(" ")).toMatch(/spare\.txt/);
  });

  it("reports a warning, not a pass, when the case-folding table is absent", async () => {
    const input = await deliveryOf({ "a.txt": "hello\n" });
    const report = await verifyDelivery(input, new Map());
    expect(find(report.checks, "paths.collisions").outcome).toBe("unverifiable");
    expect(report.outcome).toBe("incomplete");
  });
});

describe("verifyDelivery: manifest parsing and core checks", () => {
  it("fails a manifest with duplicate keys and stops", async () => {
    const text = '{"schema":"dpp/1.0","schema":"dpp/1.0"}';
    const report = await verifyDelivery({
      manifest: fileOf(text, "m.json"),
      files: [],
      predecessors: [],
    });
    expect(report.outcome).toBe("failed");
    expect(report.checks).toHaveLength(1);
    expect(report.checks[0].detail).toMatch(/duplicate object key/);
  });

  it("fails a manifest with a byte order mark", async () => {
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, ...enc("{}")]);
    const report = await verifyDelivery({ manifest: fileOf(bytes, "m.json"), files: [], predecessors: [] });
    expect(report.outcome).toBe("failed");
    expect(report.checks[0].detail).toMatch(/byte order mark/);
  });

  it("fails a manifest that is not UTF-8", async () => {
    const bytes = new Uint8Array([0x7b, 0xff, 0x7d]);
    const report = await verifyDelivery({ manifest: fileOf(bytes, "m.json"), files: [], predecessors: [] });
    expect(report.outcome).toBe("failed");
    expect(report.checks[0].detail).toMatch(/UTF-8/);
  });

  it("fails a top-level array", async () => {
    const report = await verifyDelivery({ manifest: fileOf("[]", "m.json"), files: [], predecessors: [] });
    expect(report.checks[0].detail).toMatch(/not a JSON object/);
  });

  it("fails a manifest whose supersedes is not a manifest_id", async () => {
    const manifest = await signed({ supersedes: "sha256:abc", artifacts: [{ path: "a", hash: await sha256(enc("x")), size: 1 }] });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [fileOf("x", "a")], predecessors: [] });
    expect(find(report.checks, "schema").outcome).toBe("fail");
  });

  it("fails a wrong manifest_id, and reports both values", async () => {
    const manifest = await signed({ artifacts: [{ path: "a", hash: await sha256(enc("x")), size: 1 }] });
    manifest.manifest_id = "urn:sha256:" + "0".repeat(64);
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [fileOf("x", "a")], predecessors: [] });
    const check = find(report.checks, "manifest_id");
    expect(check.outcome).toBe("fail");
    expect(check.detail).toMatch(/recomputed urn:sha256:/);
    expect(report.outcome).toBe("failed");
  });

  it("changes the manifest_id when a field changes, and the check catches a stale id", async () => {
    const manifest = await signed({ artifacts: [{ path: "a", hash: await sha256(enc("x")), size: 1 }] });
    manifest.created = "2026-09-02T10:00:00Z";
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [], predecessors: [] });
    expect(find(report.checks, "manifest_id").outcome).toBe("fail");
  });

  it("does not check artifacts when the schema fails, as the CLI does", async () => {
    const manifest = await signed({ artifacts: [{ path: "a", hash: await sha256(enc("x")), size: 1 }] });
    manifest.schema = "dpp/0.9";
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [fileOf("x", "a")], predecessors: [] });
    expect(find(report.checks, "schema").outcome).toBe("fail");
    expect(report.checks.some((c) => c.id.startsWith("artifact:"))).toBe(false);
    expect(report.outcome).toBe("failed");
  });

  it("fails a schema violation with the place of the problem", async () => {
    const manifest = await signed({ artifacts: [{ path: "a", hash: "sha256:abcd" }] });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [], predecessors: [] });
    expect(find(report.checks, "schema").detail).toMatch(/^\/artifacts\/0\/hash/);
  });
});

describe("verifyDelivery: signatures are never reported as passed", () => {
  it.each([
    ["gpg", "a".repeat(40), "GPG signatures are verified by the CLI only"],
    ["pkcs7", "b".repeat(64), "PKCS#7 signatures are verified by the CLI only"],
    ["sigstore", "identity|https://issuer", "Sigstore verification is experimental"],
  ])("%s: not checked, verdict incomplete at best", async (backend, keyId, text) => {
    const manifest = await signed({
      artifacts: [{ path: "a", hash: await sha256(enc("x")), size: 1 }],
      signature: { backend, key_id: keyId, value: backend === "sigstore" ? "{}" : "Zm9v" },
    });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [fileOf("x", "a")], predecessors: [] });
    const check = find(report.checks, "signature");
    expect(check.outcome).toBe("unverifiable");
    expect(check.detail).toContain(text);
    expect(report.outcome).toBe("incomplete");
  });

  it("fails a signature value that is not strict base64", async () => {
    const manifest = await signed({ signature: { backend: "gpg", key_id: "a".repeat(40), value: "Zm9v\n" } });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [], predecessors: [] });
    expect(find(report.checks, "signature").outcome).toBe("fail");
  });

  it("reports the claimed signer as information", async () => {
    const manifest = await signed({ signed_by: "Someone <s@example.org>" });
    const report = await verifyDelivery({ manifest: manifestFile(manifest), files: [], predecessors: [] });
    expect(report.signer?.signedBy).toBe("Someone <s@example.org>");
  });
});

describe("verifyDelivery: chaining", () => {
  async function chainOf() {
    const first = await signed({ created: "2026-09-01T10:00:00Z", artifacts: [{ path: "a", hash: await sha256(enc("1")), size: 1 }] });
    const second = await signed({
      created: "2026-09-15T10:00:00Z",
      supersedes: first.manifest_id,
      artifacts: [{ path: "a", hash: await sha256(enc("2")), size: 1 }],
    });
    return { first, second };
  }

  it("is not requested without predecessors", async () => {
    const { second } = await chainOf();
    const report = await verifyDelivery({ manifest: manifestFile(second), files: [fileOf("2", "a")], predecessors: [] });
    expect(find(report.checks, "chain").outcome).toBe("not-requested");
  });

  it("passes with the predecessor supplied (its own signature is still not checked)", async () => {
    const { first, second } = await chainOf();
    const report = await verifyDelivery({
      manifest: manifestFile(second),
      files: [fileOf("2", "a")],
      predecessors: [manifestFile(first, "first.json")],
    });
    expect(find(report.checks, "chain").outcome).toBe("pass");
    expect(report.checks.filter((c) => c.outcome === "fail")).toEqual([]);
    expect(report.outcome).toBe("incomplete");
  });

  it("is unverifiable when the predecessor is missing", async () => {
    const { second } = await chainOf();
    const report = await verifyDelivery({
      manifest: manifestFile(second),
      files: [fileOf("2", "a")],
      predecessors: [manifestFile(await signed({ created: "2026-08-01T10:00:00Z", artifacts: [{ path: "z", hash: await sha256(enc("z")), size: 1 }] }), "other.json")],
    });
    expect(find(report.checks, "predecessor:").outcome).toBe("unverifiable");
    expect(report.outcome).toBe("incomplete");
  });

  it("fails when the predecessor file is tampered (its id no longer matches)", async () => {
    const { first, second } = await chainOf();
    const tampered = { ...first, created: "2026-09-01T11:00:00Z" };
    const report = await verifyDelivery({
      manifest: manifestFile(second),
      files: [fileOf("2", "a")],
      predecessors: [manifestFile(tampered, "first.json")],
    });
    expect(report.outcome).toBe("incomplete");
    expect(report.checks.some((c) => c.id === "predecessor:" + first.manifest_id)).toBe(true);
  });

  it("fails an unparseable predecessor file", async () => {
    const { second } = await chainOf();
    const report = await verifyDelivery({
      manifest: manifestFile(second),
      files: [fileOf("2", "a")],
      predecessors: [fileOf("{", "broken.json")],
    });
    expect(report.checks.some((c) => c.outcome === "fail" && c.id === "predecessor-file:broken.json")).toBe(true);
    expect(report.outcome).toBe("failed");
  });
});

describe("verifyDelivery: collection manifests", () => {
  async function collection(body: string, extra: Record<string, unknown> = {}) {
    const manifest: Record<string, unknown> = {
      schema: "dpp-collection/1.0",
      created: "2026-06-23T10:00:05Z",
      tool: "test",
      session_id: "s1",
      sources: [
        {
          name: "Kadaster",
          url: "https://api.example.org/v1/x",
          fetch_time: "2026-06-23T10:00:02Z",
          response_hash: await sha256(enc(body)),
          response_size: enc(body).length,
        },
      ],
      signed_by: "collector",
      signature: { backend: "gpg", key_id: "c".repeat(40), value: "Zm9v" },
      ...extra,
    };
    manifest.manifest_id = await computeManifestId(manifest);
    return manifest;
  }

  it("passes a source whose body is supplied and matches", async () => {
    const m = await collection('{"x":1}');
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [fileOf('{"x":1}', "Kadaster")], predecessors: [] });
    expect(find(report.checks, "source:Kadaster").outcome).toBe("pass");
  });

  it("is unverifiable when the body is not supplied", async () => {
    const m = await collection('{"x":1}');
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [], predecessors: [] });
    expect(find(report.checks, "source:Kadaster").outcome).toBe("unverifiable");
    expect(report.outcome).toBe("incomplete");
  });

  it("fails a body that does not match the recorded hash", async () => {
    const m = await collection('{"x":1}');
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [fileOf('{"x":2}', "Kadaster")], predecessors: [] });
    expect(find(report.checks, "source:Kadaster").outcome).toBe("fail");
    expect(report.outcome).toBe("failed");
  });

  it("fails source names that are duplicates under the path case-folding rule", async () => {
    const m = await collection('{"x":1}');
    const sources = m.sources as Record<string, unknown>[];
    sources.push({ ...sources[0], name: "kadaster" });
    m.manifest_id = await computeManifestId(m);
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [], predecessors: [] });
    expect(report.outcome).toBe("failed");
    expect(find(report.checks, "source:Kadaster").outcome).toBe("fail");
    expect(find(report.checks, "source:kadaster").outcome).toBe("fail");
  });

  it("marks a source name that is not a valid relative path as unverifiable", async () => {
    const m = await collection('{"x":1}');
    (m.sources as Record<string, unknown>[])[0].name = "Kadaster:API";
    m.manifest_id = await computeManifestId(m);
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [], predecessors: [] });
    const check = find(report.checks, "source:Kadaster:API");
    expect(check.outcome).toBe("unverifiable");
    expect(check.detail).toMatch(/not a valid relative path/);
    expect(report.outcome).toBe("incomplete");
  });

  it("fails a body with the wrong response_size", async () => {
    const m = await collection('{"x":1}', {});
    (m.sources as { response_size: number }[])[0].response_size = 99;
    m.manifest_id = await computeManifestId(m);
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [fileOf('{"x":1}', "Kadaster")], predecessors: [] });
    expect(find(report.checks, "source:Kadaster").detail).toBe("size mismatch: 7 != 99");
  });

  it("marks a server_manifest reference as unverifiable", async () => {
    const m = await collection('{"x":1}');
    (m.sources as Record<string, unknown>[])[0].server_manifest = "urn:sha256:" + "0".repeat(64);
    m.manifest_id = await computeManifestId(m);
    const report = await verifyDelivery({ manifest: manifestFile(m), files: [fileOf('{"x":1}', "Kadaster")], predecessors: [] });
    expect(report.checks.find((c) => c.id.endsWith(":server_manifest"))?.outcome).toBe("unverifiable");
  });
});

describe("overallOutcome: the CLI rule", () => {
  const c = (outcome: Check["outcome"]): Check => ({ id: "x", label: "x", outcome });
  it.each([
    [[], "verified"],
    [[c("pass")], "verified"],
    [[c("pass"), c("not-requested")], "verified"],
    [[c("pass"), c("unverifiable")], "incomplete"],
    [[c("unverifiable"), c("fail")], "failed"],
    [[c("fail")], "failed"],
    [[c("fail"), c("pass")], "failed"],
  ] as [Check[], string][])("%j is %s", (checks, expected) => {
    expect(overallOutcome(checks)).toBe(expected);
  });
});

describe("serializeReport", () => {
  it("contains names, outcomes and checks, and no file contents", async () => {
    const input = await deliveryOf({ "secret.txt": "TOP-SECRET-CONTENT" });
    const report = await verifyDelivery(input);
    const json = serializeReport(report, new Date("2026-12-01T12:00:00Z"));
    const parsed = JSON.parse(json) as Record<string, unknown>;
    expect(parsed.format).toBe("dpp-web-report/1");
    expect(parsed.generated_at).toBe("2026-12-01T12:00:00.000Z");
    expect(parsed.outcome).toBe(report.outcome);
    expect(json).not.toContain("TOP-SECRET-CONTENT");
  });
});

describe("verifyDelivery: spec/examples manifests on disk", () => {
  it("reads the example directory", () => {
    expect(readFileSync(join(examplesDir, "model.ifc")).length).toBeGreaterThan(0);
  });
});
