import { describe, expect, it } from "vitest";
import { JsonSyntaxError, parseStrictJson } from "../src/json";

describe("parseStrictJson: accepted input", () => {
  it.each([
    ["{}", {}],
    ["[]", []],
    ['{"a":1,"b":[true,false,null],"c":"x"}', { a: 1, b: [true, false, null], c: "x" }],
    [' \t\r\n{"a" : 2 }\n', { a: 2 }],
    ["-0", -0],
    ["0.5", 0.5],
    ["1e30", 1e30],
    ["6.0", 6],
    ["6e0", 6],
    ['"\\u00e9"', "\u00e9"],
    ['"\\ud83d\\ude00"', "\u{1F600}"],
    ['"a\\/b\\\\c\\"d\\b\\f\\n\\r\\t"', 'a/b\\c"d\b\f\n\r\t'],
    ["9007199254740991", 9007199254740991],
    ["-9007199254740991", -9007199254740991],
  ])("parses %j", (text, expected) => {
    expect(parseStrictJson(text)).toEqual(expected);
  });

  it("keeps the key __proto__ as an ordinary property", () => {
    const value = parseStrictJson('{"__proto__":{"x":1}}') as Record<string, unknown>;
    expect(Object.keys(value)).toEqual(["__proto__"]);
    expect(Object.getPrototypeOf(value)).toBe(null);
  });

  it("accepts the same key written with different escapes only once", () => {
    expect(() => parseStrictJson('{"a":1,"\\u0062":2}')).not.toThrow();
  });
});

describe("parseStrictJson: rejected input", () => {
  const cases: [string, RegExp][] = [
    ['{"a":1,"a":2}', /duplicate object key "a"/],
    ['{"a":1,"\\u0061":2}', /duplicate object key "a"/],
    ['{"":1,"":2}', /duplicate object key ""/],
    ['{"x":{"a":1,"a":1}}', /duplicate/],
    ['[{"a":1},{"a":1,"a":1}]', /duplicate/],
    ["\ufeff{}", /byte order mark/],
    ['"\\ud800"', /lone surrogate/],
    ['"\\udc00"', /lone surrogate/],
    ['"\\ud800x"', /lone surrogate/],
    ['{"\\ud800":1}', /lone surrogate/],
    ["9007199254740992", /integer outside/],
    ["-9007199254740992", /integer outside/],
    ["1e400", /not finite/],
    ["-1e400", /not finite/],
    ["01", /unexpected data/],
    ["+1", /unexpected character/],
    [".5", /unexpected character/],
    ["1.", /unexpected data/],
    ["[1,]", /unexpected character/],
    ['{"a":1,}', /expected an object key/],
    ['{"a" 1}', /expected ':'/],
    ['{"a":1', /expected ',' or '}'/],
    ["[1 2]", /expected ',' or '\]'/],
    ['"abc', /unterminated string/],
    ['"a\tb"', /control character/],
    ['"a\u0001b"', /control character/],
    ['"\\x"', /invalid escape/],
    ['"\\u12"', /invalid unicode escape/],
    ["NaN", /unexpected character/],
    ["", /unexpected end of input/],
    ["{} {}", /unexpected data/],
    ["tru", /unexpected character/],
  ];
  it.each(cases)("rejects %j", (text, message) => {
    expect(() => parseStrictJson(text)).toThrow(JsonSyntaxError);
    expect(() => parseStrictJson(text)).toThrow(message);
  });

  it("rejects nesting deeper than 1000 levels", () => {
    const deep = "[".repeat(1001) + "]".repeat(1001);
    expect(() => parseStrictJson(deep)).toThrow(/nesting too deep/);
  });

  it("accepts nesting of exactly 1000 levels", () => {
    const deep = "[".repeat(1000) + "]".repeat(1000);
    expect(() => parseStrictJson(deep)).not.toThrow();
  });

  it("reports the offset of the error", () => {
    try {
      parseStrictJson('{"a":1,"a":2}');
      throw new Error("expected failure");
    } catch (error) {
      expect((error as JsonSyntaxError).position).toBe(7);
    }
  });
});
