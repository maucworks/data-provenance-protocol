// Expands a delivery ZIP (for example a configurator export or an
// onderlegger delivery) into the manifest plus its files for verification.
//
// Rules (v1):
// - Exactly one manifest.json at the ZIP root. Anything nested is an
//   ordinary file and stays unmatched.
// - File entries map by their ZIP path; directories are skipped.
// - Unsafe entry names (absolute paths, drive letters, backslashes,
//   empty / "." / ".." segments) fail the whole ZIP: never write
//   outside the delivery, not even by accident.
// - Size and entry caps blunt zip bombs; the values fit real
//   deliveries (a few MB) with wide margin.
// - Nested ZIPs are opaque files, never recursed into.
//
// Runs on the main thread on purpose (useWebWorkers: false), so the
// page needs no worker-src CSP source and makes no network requests.

import { BlobReader, BlobWriter, configure, ZipReader } from "@zip.js/zip.js";
import type { SuppliedFile } from "./verify";

configure({ useWebWorkers: false });

export const ZIP_MAX_ENTRIES = 20000;
export const ZIP_MAX_TOTAL_BYTES = 1024 * 1024 * 1024;
export const ZIP_MAX_FILE_BYTES = 500 * 1024 * 1024;

export interface ZipLimits {
  readonly maxEntries?: number;
  readonly maxTotalBytes?: number;
  readonly maxFileBytes?: number;
}

export interface ZipDelivery {
  readonly manifest: SuppliedFile;
  /** Every usable file entry except the manifest itself. */
  readonly files: SuppliedFile[];
  /** File entries seen, manifest included, directories excluded. */
  readonly totalFiles: number;
}

export class ZipIntakeError extends Error {
  readonly name = "ZipIntakeError";
}

/** A ZIP entry name that is safe to treat as a manifest-relative path. */
function cleanEntryName(raw: string): string {
  if (raw === "" || raw.startsWith("/") || raw.includes("\\") || /^[A-Za-z]:/.test(raw)) {
    throw new ZipIntakeError(`unsafe entry name in ZIP: ${JSON.stringify(raw)}`);
  }
  const parts = raw.split("/");
  for (const part of parts) {
    if (part === "" || part === "." || part === "..") {
      throw new ZipIntakeError(`unsafe entry name in ZIP: ${JSON.stringify(raw)}`);
    }
  }
  return raw;
}

export async function expandDeliveryZip(blob: Blob, limits: ZipLimits = {}): Promise<ZipDelivery> {
  const maxEntries = limits.maxEntries ?? ZIP_MAX_ENTRIES;
  const maxTotalBytes = limits.maxTotalBytes ?? ZIP_MAX_TOTAL_BYTES;
  const maxFileBytes = limits.maxFileBytes ?? ZIP_MAX_FILE_BYTES;

  const reader = new ZipReader(new BlobReader(blob));
  try {
    let entries;
    try {
      entries = await reader.getEntries();
    } catch {
      throw new ZipIntakeError("not a ZIP file: the archive could not be read");
    }
    const manifests: SuppliedFile[] = [];
    const files: SuppliedFile[] = [];
    let totalBytes = 0;
    let fileCount = 0;
    for (const entry of entries) {
      if (entry.directory) continue;
      const name = cleanEntryName(entry.filename);
      if (entry.uncompressedSize > maxFileBytes) {
        throw new ZipIntakeError(`entry too large in ZIP: ${name}`);
      }
      totalBytes += entry.uncompressedSize;
      if (totalBytes > maxTotalBytes) {
        throw new ZipIntakeError("ZIP contents too large");
      }
      fileCount += 1;
      if (fileCount > maxEntries) {
        throw new ZipIntakeError("too many entries in ZIP");
      }
      const data = await entry.getData(new BlobWriter());
      const file = { path: name, blob: data };
      if (name === "manifest.json") manifests.push(file);
      else files.push(file);
    }
    if (manifests.length === 0) {
      throw new ZipIntakeError("no manifest.json at the root of the ZIP");
    }
    if (manifests.length > 1) {
      throw new ZipIntakeError("multiple manifest.json entries at the root of the ZIP");
    }
    return { manifest: manifests[0], files, totalFiles: fileCount };
  } finally {
    await reader.close();
  }
}

/**
 * Manifest-listed paths from parsed manifest JSON, or null when the
 * text is not a manifest we understand. Lets the UI report how many
 * ZIP entries the manifest actually covers.
 */
export function listedPaths(manifestText: string): Set<string> | null {
  let doc: unknown;
  try {
    doc = JSON.parse(manifestText);
  } catch {
    return null;
  }
  if (typeof doc !== "object" || doc === null) return null;
  const record = doc as Record<string, unknown>;
  const pick = (items: unknown, key: string): Set<string> | null => {
    if (!Array.isArray(items)) return null;
    const out = new Set<string>();
    for (const item of items) {
      if (typeof item === "object" && item !== null) {
        const value = (item as Record<string, unknown>)[key];
        if (typeof value === "string") out.add(value);
      }
    }
    return out;
  };
  if (record["schema"] === "dpp/1.0") return pick(record["artifacts"], "path");
  if (record["schema"] === "dpp-collection/1.0") return pick(record["sources"], "name");
  return null;
}
