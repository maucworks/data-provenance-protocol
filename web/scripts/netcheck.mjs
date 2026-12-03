// Manual check (WP-06): no network requests during verification.
//
// Loads the built demo, supplies a manifest and files through the file
// inputs, waits for the verdict, and fails if any request happens after
// page load. The CSP already forbids them with connect-src 'none';
// this proves none are attempted.
//
// Prerequisites (one-off, not project dependencies):
//   npm install --no-save playwright-core   (needs network)
//   a Chromium binary (here: /usr/bin/chromium)
//
// Run (with web/dist/ served on $DPP_URL, default http://127.0.0.1:8901/):
//   npm install --no-save playwright-core   (any scratch dir on NODE_PATH)
//   NODE_PATH=/path/to/node_modules node web/scripts/netcheck.mjs
//
// Uses the committed example manifest + model.ifc as the delivery.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright-core"));
} catch {
  throw new Error(
    "playwright-core not found: npm install --no-save playwright-core " +
    "in a scratch dir and set NODE_PATH to its node_modules",
  );
}

const HERE = dirname(fileURLToPath(import.meta.url));
const SPEC = process.env.DPP_SPEC || join(HERE, "..", "..", "spec") + "/";

const PAGE_URL = process.env.DPP_URL || "http://127.0.0.1:8901/";
const CHROME = process.env.CHROME_PATH || "/usr/bin/chromium";

const manifest = JSON.parse(
  readFileSync(SPEC + "examples/server-side-manifest.json", "utf8"),
);
const files = ["model.ifc"].map((name) => ({
  name,
  mimeType: "application/octet-stream",
  buffer: readFileSync(SPEC + "examples/" + name),
}));

const browser = await chromium.launch({
  executablePath: CHROME,
  args: ["--headless=new", "--no-sandbox", "--disable-gpu"],
});
const page = await browser.newPage();
const afterLoad = [];
let loaded = false;
page.on("request", (request) => {
  if (loaded) afterLoad.push(request.url());
});
await page.goto(PAGE_URL, { waitUntil: "load" });
loaded = true;

await page.setInputFiles("#manifest-input", {
  name: "manifest.json",
  mimeType: "application/json",
  buffer: Buffer.from(JSON.stringify(manifest)),
});
await page.setInputFiles("#files-input", files);
await page.waitForFunction(
  () =>
    document.body.textContent.includes("Incomplete") ||
    document.body.textContent.includes("verified") ||
    document.body.textContent.includes("failed"),
  { timeout: 15000 },
);
await browser.close();
if (afterLoad.length > 0) {
  console.error(`FAIL: ${afterLoad.length} request(s) after load:`);
  for (const url of afterLoad) console.error("  " + url);
  process.exit(1);
}
console.log("PASS: no requests after page load during verification");
