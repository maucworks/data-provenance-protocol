import { describe, expect, it } from "vitest";
import { addIntegrity, integrityOf } from "../plugins/sri";

const assets: Record<string, Uint8Array> = {
  "assets/index.js": new TextEncoder().encode("console.log(1);"),
  "assets/index.css": new TextEncoder().encode("body{}"),
};
const read = (path: string) => assets[path];

describe("addIntegrity", () => {
  it("adds a sha384 integrity attribute to a local module script", () => {
    const html = '<script type="module" crossorigin src="./assets/index.js"></script>';
    const out = addIntegrity(html, read);
    expect(out).toContain(`integrity="${integrityOf(assets["assets/index.js"])}"`);
    expect(integrityOf(assets["assets/index.js"])).toMatch(/^sha384-[A-Za-z0-9+/]+=*$/);
  });

  it("does not duplicate crossorigin", () => {
    const html = '<script type="module" crossorigin src="./assets/index.js"></script>';
    const out = addIntegrity(html, read);
    expect(out.match(/crossorigin/g)).toHaveLength(1);
  });

  it("adds crossorigin when it is missing", () => {
    const html = '<script type="module" src="/assets/index.js"></script>';
    expect(addIntegrity(html, read)).toContain('crossorigin="anonymous"');
  });

  it("handles a stylesheet link", () => {
    const html = '<link rel="stylesheet" crossorigin href="./assets/index.css">';
    const out = addIntegrity(html, read);
    expect(out).toContain(`integrity="${integrityOf(assets["assets/index.css"])}"`);
  });

  it("leaves external references and missing files unchanged", () => {
    const external = '<script src="https://example.org/x.js"></script>';
    expect(addIntegrity(external, read)).toBe(external);
    const missing = '<script src="./assets/none.js"></script>';
    expect(addIntegrity(missing, read)).toBe(missing);
  });

  it("does not touch tags that already have integrity", () => {
    const html = '<script src="./assets/index.js" integrity="sha384-x"></script>';
    expect(addIntegrity(html, read)).toBe(html);
  });

  it("leaves non-stylesheet links alone", () => {
    const html = '<link rel="icon" href="./assets/index.css">';
    expect(addIntegrity(html, read)).toBe(html);
  });
});
