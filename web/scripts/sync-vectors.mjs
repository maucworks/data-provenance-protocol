// Copies the published spec files into public/ so the built page serves
// them at exactly the URLs their $id fields name
// (https://maucworks.github.io/data-provenance-protocol/spec/...).
// The copies are generated and not committed; spec/ stays the only source.
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const specRoot = join(webRoot, "..", "spec");
const target = join(webRoot, "public", "spec");

if (!existsSync(specRoot)) {
  throw new Error(`shared spec files not found at ${specRoot}`);
}
rmSync(target, { recursive: true, force: true });
mkdirSync(join(target, "testvectors"), { recursive: true });
for (const name of readdirSync(specRoot)) {
  if (name.endsWith(".json")) {
    cpSync(join(specRoot, name), join(target, name));
  }
}
for (const name of readdirSync(join(specRoot, "testvectors"))) {
  if (name.endsWith(".json") || name.endsWith(".txt")) {
    cpSync(join(specRoot, "testvectors", name), join(target, "testvectors", name));
  }
}
console.log(`copied spec files to ${target}`);
