// Delivery-ZIP intake: expansion, safety rules and end-to-end verification.
// ZIPs are built in-test with zip.js, so no binary fixtures live in git.

import { BlobReader, BlobWriter, Uint8ArrayReader, ZipReader, ZipWriter } from "@zip.js/zip.js";
import { describe, expect, it } from "vitest";
import { computeManifestId, toHex } from "../src/canonical";
import { verifyDelivery } from "../src/verify";
import { expandDeliveryZip, listedPaths, ZipIntakeError } from "../src/zip";

const enc = (s: string) => new TextEncoder().encode(s);

async function sha256(url: Uint8Array<ArrayBuffer>): Promise<string> {
  return "sha256:" + toHex(await crypto.subtle.digest("SHA-256", url));
}

async function serverManifest(files: { path: string; bytes: Uint8Array<ArrayBuffer> }[]): Promise<string> {
  const artifacts = [];
  for (const file of files) {
    artifacts.push({ path: file.path, hash: await sha256(file.bytes), size: file.bytes.length });
  }
  const manifest: Record<string, unknown> = {
    schema: "dpp/1.0",
    created: "2026-09-01T10:00:00Z",
    artifacts,
    metadata: {},
    extensions: {},
    supersedes: null,
    signed_by: "test",
    signature: { backend: "gpg", key_id: "a".repeat(40), value: "c2lnbmF0dXJl" },
  };
  manifest["manifest_id"] = await computeManifestId(manifest);
  return JSON.stringify(manifest);
}

async function collectionManifest(
  bodies: { name: string; bytes: Uint8Array<ArrayBuffer> }[],
): Promise<string> {
  const sources = [];
  for (const body of bodies) {
    sources.push({
      name: body.name,
      url: "https://example.invalid/collections/x",
      fetch_time: "2026-09-01T10:00:00Z",
      response_hash: await sha256(body.bytes),
      response_size: body.bytes.length,
    });
  }
  const manifest: Record<string, unknown> = {
    schema: "dpp-collection/1.0",
    created: "2026-09-01T10:00:00Z",
    tool: "test",
    session_id: "test-001",
    sources,
    extensions: {},
    signed_by: "test",
    signature: { backend: "gpg", key_id: "a".repeat(40), value: "c2lnbmF0dXJl" },
  };
  manifest["manifest_id"] = await computeManifestId(manifest);
  return JSON.stringify(manifest);
}

async function makeZip(entries: { name: string; bytes: Uint8Array<ArrayBuffer> }[]): Promise<Blob> {
  const writer = new ZipWriter(new BlobWriter("application/zip"));
  for (const entry of entries) {
    await writer.add(entry.name, new Uint8ArrayReader(entry.bytes));
  }
  return writer.close();
}

function blobOf(text: string): Blob {
  return new Blob([enc(text)], { type: "application/json" });
}

/** Minimal stored-method ZIP writer: the only way to produce two
 *  entries with the same name, which ZipWriter itself refuses. */
function rawStoredZip(entries: { name: string; bytes: Uint8Array<ArrayBuffer> }[]): Blob {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  const crc = (bytes: Uint8Array): number => {
    let c = 0xffffffff;
    for (const b of bytes) c = table[(c ^ b) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const parts: BlobPart[] = [];
  const central: BlobPart[] = [];
  let offset = 0;
  for (const entry of entries) {
    const name = enc(entry.name);
    const checksum = crc(entry.bytes);
    const header = new DataView(new ArrayBuffer(30));
    header.setUint32(0, 0x04034b50, true);
    header.setUint16(4, 20, true);
    header.setUint16(6, 0x0800, true);
    header.setUint16(8, 0, true);
    header.setUint32(10, 0, true);
    header.setUint32(14, checksum, true);
    header.setUint32(18, entry.bytes.length, true);
    header.setUint32(22, entry.bytes.length, true);
    header.setUint16(26, name.length, true);
    header.setUint16(28, 0, true);
    parts.push(header.buffer, name, entry.bytes as BlobPart);
    const dir = new DataView(new ArrayBuffer(46));
    dir.setUint32(0, 0x02014b50, true);
    dir.setUint16(4, 20, true);
    dir.setUint16(6, 20, true);
    dir.setUint16(8, 0x0800, true);
    dir.setUint16(10, 0, true);
    dir.setUint32(12, 0, true);
    dir.setUint32(16, checksum, true);
    dir.setUint32(20, entry.bytes.length, true);
    dir.setUint32(24, entry.bytes.length, true);
    dir.setUint16(28, name.length, true);
    dir.setUint16(30, 0, true);
    dir.setUint16(32, 0, true);
    dir.setUint16(34, 0, true);
    dir.setUint32(36, 0, true);
    dir.setUint32(40, 0, true);
    dir.setUint32(42, offset, true);
    central.push(dir.buffer, name);
    offset += 30 + name.length + entry.bytes.length;
  }
  const cdBlob = new Blob(central);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true);
  end.setUint16(8, entries.length, true);
  end.setUint16(10, entries.length, true);
  end.setUint32(12, cdBlob.size, true);
  end.setUint32(16, offset, true);
  end.setUint16(20, 0, true);
  parts.push(cdBlob, end.buffer);
  return new Blob(parts, { type: "application/zip" });
}

describe("expandDeliveryZip", () => {
  it("expands a server-side delivery and verifies it", async () => {
    const body = enc("model-bytes");
    const manifest = await serverManifest([{ path: "model.ifc", bytes: body }]);
    const zip = await makeZip([
      { name: "manifest.json", bytes: enc(manifest) },
      { name: "model.ifc", bytes: body },
    ]);
    const delivery = await expandDeliveryZip(zip);
    expect(delivery.manifest.path).toBe("manifest.json");
    expect(delivery.files.map((f) => f.path)).toEqual(["model.ifc"]);
    expect(delivery.totalFiles).toBe(2);

    const report = await verifyDelivery({
      manifest: { path: "manifest.json", blob: blobOf(manifest) },
      files: [{ path: "model.ifc", blob: new Blob([body]) }],
      predecessors: [],
    });
    expect(report.checks.filter((c) => c.outcome === "fail")).toEqual([]);
    expect(report.checks.find((c) => c.id.endsWith("signature"))?.outcome).toBe("unverifiable");
    expect(report.outcome).toBe("incomplete");
  });

  it("ignores unlisted extra files", async () => {
    const body = enc("model-bytes");
    const manifest = await serverManifest([{ path: "model.ifc", bytes: body }]);
    const zip = await makeZip([
      { name: "manifest.json", bytes: enc(manifest) },
      { name: "model.ifc", bytes: body },
      { name: "README.txt", bytes: enc("not covered") },
      { name: "responses/extra.geojson", bytes: enc("{}") },
    ]);
    const delivery = await expandDeliveryZip(zip);
    expect(delivery.files.map((f) => f.path).sort()).toEqual([
      "README.txt",
      "model.ifc",
      "responses/extra.geojson",
    ]);
    const listed = listedPaths(await delivery.manifest.blob.text());
    expect(listed).not.toBeNull();
    const covered = delivery.files.filter((f) => listed!.has(f.path));
    expect(covered.map((f) => f.path)).toEqual(["model.ifc"]);
  });

  it("uses the root manifest and leaves a nested one alone", async () => {
    const body = enc("model-bytes");
    const manifest = await serverManifest([{ path: "model.ifc", bytes: body }]);
    const zip = await makeZip([
      { name: "manifest.json", bytes: enc(manifest) },
      { name: "model.ifc", bytes: body },
      { name: "docs/manifest.json", bytes: enc("{}") },
    ]);
    const delivery = await expandDeliveryZip(zip);
    expect(JSON.parse(await delivery.manifest.blob.text())["schema"]).toBe("dpp/1.0");
    expect(delivery.files.map((f) => f.path).sort()).toEqual(["docs/manifest.json", "model.ifc"]);
  });

  it("fails without a root manifest", async () => {
    const zip = await makeZip([{ name: "docs/manifest.json", bytes: enc("{}") }]);
    await expect(expandDeliveryZip(zip)).rejects.toThrow(ZipIntakeError);
    await expect(expandDeliveryZip(zip)).rejects.toThrow("no manifest.json");
  });

  it("fails on duplicate root manifests", async () => {
    const zip = rawStoredZip([
      { name: "manifest.json", bytes: enc("{}") },
      { name: "manifest.json", bytes: enc("{}") },
    ]);
    await expect(expandDeliveryZip(zip)).rejects.toThrow("multiple manifest.json");
  });

  it.each(["../evil.json", "/abs.json", "C:\\win.json", "a//b.json", "sub/../../x.json"])(
    "rejects unsafe entry %s",
    async (name) => {
      const zip = await makeZip([
        { name: "manifest.json", bytes: enc("{}") },
        { name, bytes: enc("x") },
      ]);
      await expect(expandDeliveryZip(zip)).rejects.toThrow(ZipIntakeError);
    },
  );

  it("rejects non-ZIP input", async () => {
    await expect(expandDeliveryZip(new Blob(["not a zip"]))).rejects.toThrow(ZipIntakeError);
  });

  it("enforces the size caps", async () => {
    const body = enc("model-bytes");
    const manifest = await serverManifest([{ path: "model.ifc", bytes: body }]);
    const zip = await makeZip([
      { name: "manifest.json", bytes: enc(manifest) },
      { name: "model.ifc", bytes: body },
    ]);
    await expect(expandDeliveryZip(zip, { maxTotalBytes: 10 })).rejects.toThrow(ZipIntakeError);
    await expect(expandDeliveryZip(zip, { maxFileBytes: 10 })).rejects.toThrow(ZipIntakeError);
    await expect(expandDeliveryZip(zip, { maxEntries: 1 })).rejects.toThrow(ZipIntakeError);
  });

  it("expands a collection delivery and verifies its sources", async () => {
    const body = enc('{"type":"FeatureCollection","features":[]}');
    const manifest = await collectionManifest([{ name: "responses/a.geojson", bytes: body }]);
    const zip = await makeZip([
      { name: "manifest.json", bytes: enc(manifest) },
      { name: "responses/a.geojson", bytes: body },
    ]);
    const delivery = await expandDeliveryZip(zip);
    const report = await verifyDelivery({
      manifest: { path: "manifest.json", blob: blobOf(manifest) },
      files: [{ path: "responses/a.geojson", blob: new Blob([body]) }],
      predecessors: [],
    });
    expect(report.checks.filter((c) => c.outcome === "fail")).toEqual([]);
    expect(report.checks.find((c) => c.id.endsWith("signature"))?.outcome).toBe("unverifiable");
    expect(report.outcome).toBe("incomplete");
    expect(delivery.files.map((f) => f.path)).toEqual(["responses/a.geojson"]);
  });

  it("a tampered ZIP entry fails verification", async () => {
    const body = enc("model-bytes");
    const manifest = await serverManifest([{ path: "model.ifc", bytes: body }]);
    const zip = await makeZip([
      { name: "manifest.json", bytes: enc(manifest) },
      { name: "model.ifc", bytes: enc("MODEL-BYTES") },
    ]);
    const delivery = await expandDeliveryZip(zip);
    const tampered = delivery.files[0].blob;
    const report = await verifyDelivery({
      manifest: { path: "manifest.json", blob: blobOf(manifest) },
      files: [{ path: "model.ifc", blob: tampered }],
      predecessors: [],
    });
    expect(report.outcome).toBe("failed");
  });
});

describe("listedPaths", () => {
  it("reads server-side and collection listings, null otherwise", () => {
    expect(listedPaths('{"schema":"dpp/1.0","artifacts":[{"path":"a"}]}')).toEqual(new Set(["a"]));
    expect(listedPaths('{"schema":"dpp-collection/1.0","sources":[{"name":"b"}]}')).toEqual(
      new Set(["b"]),
    );
    expect(listedPaths("not json")).toBeNull();
    expect(listedPaths('{"schema":"other"}')).toBeNull();
  });
});

describe("zip round-trip sanity", () => {
  it("zip.js writes entries this reader accepts", async () => {
    const zip = await makeZip([{ name: "a/b.txt", bytes: enc("hi") }]);
    const reader = new ZipReader(new BlobReader(zip));
    try {
      const entries = await reader.getEntries();
      expect(entries.map((e) => e.filename)).toEqual(["a/b.txt"]);
    } finally {
      await reader.close();
    }
  });
});
