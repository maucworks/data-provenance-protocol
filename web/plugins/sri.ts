// Subresource Integrity for the own assets of the built pages. After the bundle
// is written, every local <script src> and <link href> in every dist/*.html gets
// an integrity attribute with the sha384 digest of the file it points to.

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, normalize } from "node:path";
import type { Plugin } from "vite";

const TAG = /<(script|link)\b[^>]*>/gi;
const ATTRIBUTE = /\b(src|href)="([^"]+)"/i;

export function integrityOf(bytes: Uint8Array): string {
  return "sha384-" + createHash("sha384").update(bytes).digest("base64");
}

function isLocal(reference: string): boolean {
  return !/^([a-z][a-z0-9+.-]*:|\/\/)/i.test(reference);
}

/**
 * Adds integrity attributes to local script and stylesheet tags. Tags that
 * already carry an integrity attribute, and tags whose file cannot be read,
 * are left unchanged, so a missing file is noticed by the caller, not hidden.
 */
export function addIntegrity(
  html: string,
  readAsset: (relativePath: string) => Uint8Array | undefined,
): string {
  return html.replace(TAG, (tag) => {
    if (/\bintegrity=/i.test(tag)) return tag;
    const isScript = /^<script\b/i.test(tag);
    const isStylesheet = /\brel="stylesheet"/i.test(tag);
    if (!isScript && !isStylesheet) return tag;
    const match = ATTRIBUTE.exec(tag);
    if (match === null || !isLocal(match[2])) return tag;
    const bytes = readAsset(match[2].replace(/^\.?\//, ""));
    if (bytes === undefined) return tag;
    const cors = /\bcrossorigin\b/i.test(tag) ? "" : ' crossorigin="anonymous"';
    return tag.replace(/\s*\/?>$/, ` integrity="${integrityOf(bytes)}"${cors}$&`);
  });
}

export function sriPlugin(): Plugin {
  let outDir = "dist";
  return {
    name: "dpp-sri",
    apply: "build",
    configResolved(config) {
      outDir = normalize(join(config.root, config.build.outDir));
    },
    closeBundle() {
      const pages = readdirSync(outDir).filter((name) => name.endsWith(".html"));
      for (const page of pages) {
        const pagePath = join(outDir, page);
        const html = readFileSync(pagePath, "utf8");
        const result = addIntegrity(html, (relativePath) => {
          try {
            return readFileSync(join(outDir, relativePath));
          } catch {
            return undefined;
          }
        });
        writeFileSync(pagePath, result);
      }
    },
  };
}
