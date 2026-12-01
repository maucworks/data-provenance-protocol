import { describe, expect, it } from "vitest";
import { algorithmOf, hashBlob } from "../src/hash";

const enc = (s: string) => new TextEncoder().encode(s);

describe("hashBlob", () => {
  it("hashes 'hello' with SHA-256 (the worked example in the spec)", async () => {
    const result = await hashBlob(new Blob([enc("hello\n")]), "sha256");
    expect(result.digest).toBe("sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03");
    expect(result.count).toBe(6);
    expect(result.overLimit).toBe(false);
  });

  it("hashes the empty file with SHA-256", async () => {
    const result = await hashBlob(new Blob([]), "sha256");
    expect(result.digest).toBe("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(result.count).toBe(0);
  });

  it("hashes with SHA-512 in the sha512: form", async () => {
    const result = await hashBlob(new Blob([enc("abc")]), "sha512");
    expect(result.digest).toMatch(/^sha512:[0-9a-f]{128}$/);
    expect(result.digest).toBe(
      "sha512:ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    );
  });

  it("returns lowercase hex", async () => {
    const result = await hashBlob(new Blob([enc("x")]), "sha256");
    expect(result.digest).toBe(result.digest?.toLowerCase());
  });

  it("counts the bytes read when the size is exactly right", async () => {
    const result = await hashBlob(new Blob([enc("hello\n")]), "sha256", 6);
    expect(result.count).toBe(6);
    expect(result.overLimit).toBe(false);
    expect(result.digest).toBeDefined();
  });

  it("reports a file one byte larger than declared without hashing it", async () => {
    const result = await hashBlob(new Blob([enc("hello\n!")]), "sha256", 6);
    expect(result.overLimit).toBe(true);
    expect(result.count).toBe(7);
    expect(result.digest).toBeUndefined();
  });

  it("reports a much larger file as count size + 1", async () => {
    const result = await hashBlob(new Blob([new Uint8Array(10_000)]), "sha256", 100);
    expect(result.overLimit).toBe(true);
    expect(result.count).toBe(101);
  });

  it("reports a shorter file with its real count", async () => {
    const result = await hashBlob(new Blob([enc("abc")]), "sha256", 10);
    expect(result.overLimit).toBe(false);
    expect(result.count).toBe(3);
  });

  it("never reads more than size + 1 bytes", async () => {
    const requested: [number?, number?][] = [];
    class SpyBlob extends Blob {
      override slice(start?: number, end?: number, type?: string): Blob {
        requested.push([start, end]);
        return super.slice(start, end, type);
      }
    }
    await hashBlob(new SpyBlob([new Uint8Array(5000)]), "sha256", 42);
    expect(requested).toEqual([[0, 43]]);
  });

  it("reads the whole file when no size is declared", async () => {
    const requested: [number?, number?][] = [];
    class SpyBlob extends Blob {
      override slice(start?: number, end?: number, type?: string): Blob {
        requested.push([start, end]);
        return super.slice(start, end, type);
      }
    }
    const result = await hashBlob(new SpyBlob([new Uint8Array(5000)]), "sha256");
    expect(requested).toEqual([]);
    expect(result.count).toBe(5000);
  });

  it("hashes a zero-length declared size", async () => {
    const result = await hashBlob(new Blob([enc("a")]), "sha256", 0);
    expect(result.overLimit).toBe(true);
    expect(result.count).toBe(1);
  });
});

describe("algorithmOf", () => {
  it.each([
    ["sha256:aa", "sha256"],
    ["sha512:aa", "sha512"],
    ["SHA256:aa", null],
    ["md5:aa", null],
    ["aa", null],
  ])("%s -> %s", (hash, expected) => {
    expect(algorithmOf(hash)).toBe(expected);
  });
});
