import { describe, expect, it } from "vitest";
import { MAX_PATH_BYTES, MAX_SEGMENT_BYTES, pathProblem, pathSyntaxProblem } from "../src/paths";

describe("pathProblem: valid paths", () => {
  it.each([
    "model.ifc",
    "meta/project.json",
    "a/b/c/d.txt",
    "com10",
    "conx.txt",
    "a/console",
    "a..b",
    ".hidden",
    "a/.b/c",
    "\u00e9/\u00fc.txt",
    "\u65e5\u672c\u8a9e/\u30d5\u30a1\u30a4\u30eb.txt",
    "\u{1F600}/x",
    "a b/c d.txt",
    "a.b.c",
  ])("accepts %j", (path) => {
    expect(pathProblem(path)).toBeNull();
  });
});

describe("pathProblem: rejected paths", () => {
  const cases: [string, RegExp][] = [
    ["", /empty segment/],
    ["/abs", /starts with \//],
    ["a/", /empty segment/],
    ["a//b", /empty segment/],
    ["./a", /\. or \.\./],
    ["a/./b", /\. or \.\./],
    ["../x", /\. or \.\./],
    ["a/../b", /\. or \.\./],
    ["..", /\. or \.\./],
    [".", /\. or \.\./],
    ["a/..", /\. or \.\./],
    ["a\\b", /forbidden character/],
    ["a:b", /forbidden character/],
    ["C:/x", /forbidden character/],
    ["a*b", /forbidden character/],
    ["a?b", /forbidden character/],
    ['a"b', /forbidden character/],
    ["a<b", /forbidden character/],
    ["a>b", /forbidden character/],
    ["a|b", /forbidden character/],
    ["a\u007fb", /forbidden character/],
    ["x\u0001", /forbidden character/],
    ["a\n", /forbidden character/],
    ["model.ifc\n", /forbidden character/],
    ["a\r", /forbidden character/],
    ["a.", /ends with a dot or a space/],
    ["a ", /ends with a dot or a space/],
    ["a /b", /ends with a dot or a space/],
    ["a/b ", /ends with a dot or a space/],
    ["a/b.", /ends with a dot or a space/],
    ["a/ ..", /ends with a dot or a space/],
    ["CON", /device name CON/],
    ["con.txt", /device name con/],
    ["a/NUL", /device name NUL/],
    ["a/Aux.log", /device name Aux/],
    ["com1", /device name com1/],
    ["LPT9.txt", /device name LPT9/],
    ["a/prn", /device name prn/],
    ["x\ud800", /not valid Unicode/],
  ];
  it.each(cases)("rejects %j", (path, message) => {
    expect(pathProblem(path)).toMatch(message);
  });

  it("rejects a non-string", () => {
    expect(pathSyntaxProblem(42)).toMatch(/not a string/);
  });

  it("rejects a decomposed (NFD) path", () => {
    const nfd = "e\u0301.txt";
    expect(nfd.normalize("NFC")).not.toBe(nfd);
    expect(pathProblem(nfd)).toMatch(/NFC/);
  });

  it("accepts the NFC form of the same name", () => {
    expect(pathProblem("\u00e9.txt")).toBeNull();
  });
});

describe("pathProblem: byte limits", () => {
  it("accepts a path of exactly 1024 bytes", () => {
    const path = ["a".repeat(255), "a".repeat(255), "a".repeat(255), "a".repeat(254), "b"].join("/");
    expect(new TextEncoder().encode(path).length).toBe(MAX_PATH_BYTES);
    expect(pathProblem(path)).toBeNull();
  });

  it("rejects a path of 1025 bytes", () => {
    const path = "a/".repeat(512) + "a";
    expect(new TextEncoder().encode(path).length).toBe(1025);
    expect(pathProblem(path)).toMatch(/longer than 1024 bytes/);
  });

  it("counts bytes, not characters, for the total length", () => {
    const path = "\u00e9".repeat(513);
    expect(path.length).toBe(513);
    expect(new TextEncoder().encode(path).length).toBe(1026);
    expect(pathProblem(path)).toMatch(/longer than 1024 bytes/);
  });

  it("accepts a segment of 255 bytes and rejects 256", () => {
    expect(pathProblem("a".repeat(MAX_SEGMENT_BYTES))).toBeNull();
    expect(pathProblem("a".repeat(MAX_SEGMENT_BYTES + 1))).toMatch(/segment longer than 255 bytes/);
  });

  it("counts a 2-byte character in a segment in bytes", () => {
    expect(new TextEncoder().encode("\u00e9".repeat(127)).length).toBe(254);
    expect(pathProblem("\u00e9".repeat(127))).toBeNull();
    expect(pathProblem("\u00e9".repeat(127) + "aa")).toMatch(/segment longer than 255 bytes/);
  });
});
