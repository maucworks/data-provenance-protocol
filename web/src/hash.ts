// Hashing of supplied files with Web Crypto (spec, "Verification", step 5,
// and "Artifact size"). A file is read once. When a size is declared, at most
// size + 1 bytes are read: reading the extra byte already proves a mismatch.

import { toHex } from "./canonical";

export type HashAlgorithm = "sha256" | "sha512";

const SUBTLE_NAMES: Record<HashAlgorithm, string> = {
  sha256: "SHA-256",
  sha512: "SHA-512",
};

export interface HashResult {
  /** "sha256:<hex>" or "sha512:<hex>"; undefined when the file is larger than the limit. */
  readonly digest?: string;
  /** Bytes read. Equals limit + 1 when the file is larger than the limit. */
  readonly count: number;
  readonly overLimit: boolean;
}

export function algorithmOf(hash: string): HashAlgorithm | null {
  if (hash.startsWith("sha256:")) return "sha256";
  if (hash.startsWith("sha512:")) return "sha512";
  return null;
}

export async function hashBlob(
  blob: Blob,
  algorithm: HashAlgorithm,
  limit?: number,
): Promise<HashResult> {
  const source = limit === undefined ? blob : blob.slice(0, limit + 1);
  const bytes = await source.arrayBuffer();
  if (limit !== undefined && bytes.byteLength > limit) {
    return { count: bytes.byteLength, overLimit: true };
  }
  const digest = await crypto.subtle.digest(SUBTLE_NAMES[algorithm], bytes);
  return { digest: `${algorithm}:${toHex(digest)}`, count: bytes.byteLength, overLimit: false };
}
