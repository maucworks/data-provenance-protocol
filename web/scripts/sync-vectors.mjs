// Copies the shared test vectors from spec/testvectors/ into public/testvectors/
// so the built page can serve them. The copy is generated and not committed;
// spec/testvectors/ stays the only source.
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const source = join(webRoot, "..", "spec", "testvectors");
const target = join(webRoot, "public", "testvectors");

if (!existsSync(source)) {
  throw new Error(`shared test vectors not found at ${source}`);
}
rmSync(target, { recursive: true, force: true });
mkdirSync(target, { recursive: true });
for (const name of readdirSync(source)) {
  if (name.endsWith(".json") || name.endsWith(".txt")) {
    cpSync(join(source, name), join(target, name));
  }
}
console.log(`copied test vectors to ${target}`);
