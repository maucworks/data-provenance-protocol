import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const webRoot = join(__dirname, "..");

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sourceFiles(path);
    return /\.(ts|tsx|js|mjs|html|css)$/.test(name) ? [path] : [];
  });
}

const FORBIDDEN = [
  /\bfetch\s*\(/,
  /XMLHttpRequest/,
  /\bWebSocket\b/,
  /\bEventSource\b/,
  /sendBeacon/,
  /importScripts/,
  /new\s+Worker\b/,
  /navigator\.serviceWorker/,
  /\bimport\s*\(\s*["'](https?:|\/\/)/,
];

describe("no network calls in the page", () => {
  const files = sourceFiles(join(webRoot, "src"));
  it("found the source files", () => {
    expect(files.length).toBeGreaterThan(5);
  });
  it.each(files.map((f) => [f.slice(webRoot.length + 1), f] as const))("%s uses no network API", (_name, file) => {
    const text = readFileSync(file, "utf8");
    for (const pattern of FORBIDDEN) {
      expect(text, `${pattern} found in ${file}`).not.toMatch(pattern);
    }
  });
});

describe.each(["index.html", "explainer.html"])(
  "%s: Content Security Policy and no inline code",
  (page) => {
    const html = readFileSync(join(webRoot, page), "utf8");
  const csp = /http-equiv="Content-Security-Policy"\s+content="([^"]+)"/.exec(html)?.[1] ?? "";

  it.each([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "connect-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
  ])("CSP contains %s", (directive) => {
    expect(csp).toContain(directive);
  });

  it("has no inline script", () => {
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/i);
  });

  it("has no inline style attribute or style element", () => {
    expect(html).not.toMatch(/<style\b/i);
    expect(html).not.toMatch(/\sstyle="/i);
  });

  it("does not load anything from another origin", () => {
    expect(html).not.toMatch(/(src|href)="https?:\/\//i);
  });
});
