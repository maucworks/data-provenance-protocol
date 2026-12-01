// Strict JSON parser for DPP manifests.
//
// JSON.parse silently keeps the last of two duplicate keys, so it cannot be
// used for manifests: the spec requires a verifier to reject duplicate keys
// (spec, "Manifest hash calculation" and "Verification", step 1). This parser
// applies the DPP input restrictions while parsing:
//   - no byte order mark,
//   - no duplicate object keys (judged after unescaping),
//   - no lone surrogates in strings or keys,
//   - no non-finite numbers,
//   - no integer token (no fraction, no exponent) outside |n| <= 2^53 - 1.
// Integer-ness is decided on the token, as the CLI does (Python int versus
// float): 1e30 is a float token and is accepted.

const MAX_DEPTH = 1000;
const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
const NUMBER_TOKEN = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;
const HEX4 = /^[0-9a-fA-F]{4}$/;

export class JsonSyntaxError extends Error {
  readonly position: number;

  constructor(message: string, position: number) {
    super(`${message} at offset ${position}`);
    this.name = "JsonSyntaxError";
    this.position = position;
  }
}

export function isWellFormed(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return false;
    }
    if (code >= 0xdc00 && code <= 0xdfff) return false;
  }
  return true;
}

class Reader {
  pos = 0;

  constructor(readonly text: string) {}

  fail(message: string): never {
    throw new JsonSyntaxError(message, this.pos);
  }

  skipWhitespace(): void {
    while (this.pos < this.text.length) {
      const c = this.text[this.pos];
      if (c === " " || c === "\t" || c === "\n" || c === "\r") this.pos++;
      else break;
    }
  }

  current(): string | undefined {
    return this.text[this.pos];
  }
}

export function parseStrictJson(text: string): unknown {
  if (text.charCodeAt(0) === 0xfeff) {
    throw new JsonSyntaxError("byte order mark is not allowed", 0);
  }
  const reader = new Reader(text);
  const value = readValue(reader, 0);
  reader.skipWhitespace();
  if (reader.pos !== text.length) reader.fail("unexpected data after the JSON value");
  return value;
}

function readValue(r: Reader, depth: number): unknown {
  r.skipWhitespace();
  const c = r.current();
  if (c === undefined) r.fail("unexpected end of input");
  if (c === "{") return readObject(r, depth + 1);
  if (c === "[") return readArray(r, depth + 1);
  if (c === '"') return readString(r);
  if (c === "-" || (c >= "0" && c <= "9")) return readNumber(r);
  for (const [literal, value] of [
    ["true", true],
    ["false", false],
    ["null", null],
  ] as const) {
    if (r.text.startsWith(literal, r.pos)) {
      r.pos += literal.length;
      return value;
    }
  }
  r.fail(`unexpected character ${JSON.stringify(c)}`);
}

function readObject(r: Reader, depth: number): Record<string, unknown> {
  if (depth > MAX_DEPTH) r.fail("nesting too deep");
  r.pos++;
  const obj = Object.create(null) as Record<string, unknown>;
  r.skipWhitespace();
  if (r.current() === "}") {
    r.pos++;
    return obj;
  }
  for (;;) {
    r.skipWhitespace();
    if (r.current() !== '"') r.fail("expected an object key");
    const keyPos = r.pos;
    const key = readString(r);
    if (Object.hasOwn(obj, key)) {
      throw new JsonSyntaxError(`duplicate object key ${JSON.stringify(key)}`, keyPos);
    }
    r.skipWhitespace();
    if (r.current() !== ":") r.fail("expected ':'");
    r.pos++;
    obj[key] = readValue(r, depth);
    r.skipWhitespace();
    const c = r.current();
    if (c === ",") {
      r.pos++;
    } else if (c === "}") {
      r.pos++;
      return obj;
    } else {
      r.fail("expected ',' or '}'");
    }
  }
}

function readArray(r: Reader, depth: number): unknown[] {
  if (depth > MAX_DEPTH) r.fail("nesting too deep");
  r.pos++;
  const items: unknown[] = [];
  r.skipWhitespace();
  if (r.current() === "]") {
    r.pos++;
    return items;
  }
  for (;;) {
    items.push(readValue(r, depth));
    r.skipWhitespace();
    const c = r.current();
    if (c === ",") {
      r.pos++;
    } else if (c === "]") {
      r.pos++;
      return items;
    } else {
      r.fail("expected ',' or ']'");
    }
  }
}

function readNumber(r: Reader): number {
  NUMBER_TOKEN.lastIndex = r.pos;
  const match = NUMBER_TOKEN.exec(r.text);
  if (match === null) r.fail("invalid number");
  const token = match[0];
  const value = Number(token);
  if (!Number.isFinite(value)) r.fail("number is not finite");
  const isIntegerToken = match[1] === undefined && match[2] === undefined;
  if (isIntegerToken && Math.abs(value) > MAX_SAFE_INTEGER) {
    r.fail("integer outside the range |n| <= 2^53 - 1");
  }
  r.pos += token.length;
  return value;
}

function readString(r: Reader): string {
  r.pos++;
  let out = "";
  let start = r.pos;
  for (;;) {
    if (r.pos >= r.text.length) r.fail("unterminated string");
    const code = r.text.charCodeAt(r.pos);
    if (code === 0x22) {
      out += r.text.slice(start, r.pos);
      r.pos++;
      break;
    }
    if (code === 0x5c) {
      out += r.text.slice(start, r.pos);
      r.pos++;
      const esc = r.current();
      switch (esc) {
        case '"':
        case "\\":
        case "/":
          out += esc;
          break;
        case "b":
          out += "\b";
          break;
        case "f":
          out += "\f";
          break;
        case "n":
          out += "\n";
          break;
        case "r":
          out += "\r";
          break;
        case "t":
          out += "\t";
          break;
        case "u": {
          const hex = r.text.slice(r.pos + 1, r.pos + 5);
          if (!HEX4.test(hex)) r.fail("invalid unicode escape");
          out += String.fromCharCode(Number.parseInt(hex, 16));
          r.pos += 4;
          break;
        }
        default:
          r.fail("invalid escape sequence");
      }
      r.pos++;
      start = r.pos;
      continue;
    }
    if (code < 0x20) r.fail("control character in string");
    r.pos++;
  }
  if (!isWellFormed(out)) {
    throw new JsonSyntaxError("lone surrogate in string", r.pos);
  }
  return out;
}
