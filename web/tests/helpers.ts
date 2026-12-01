import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

/** The repository root's spec/ directory: the single source of the shared fixtures. */
export const specDir = join(here, "..", "..", "spec");
export const vectorsDir = join(specDir, "testvectors");
export const examplesDir = join(specDir, "examples");

export function readVector<T = unknown>(name: string): T {
  return JSON.parse(readFileSync(join(vectorsDir, name), "utf8")) as T;
}

export function readExample(relative: string): string {
  return readFileSync(join(examplesDir, relative), "utf8");
}

export function fileOf(content: string | Uint8Array, path: string): { path: string; blob: Blob } {
  const bytes = typeof content === "string" ? new TextEncoder().encode(content) : new Uint8Array(content);
  return { path, blob: new Blob([bytes]) };
}
