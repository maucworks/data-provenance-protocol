// Field format rules, the code counterpart of the schema patterns and of the
// rules in spec/testvectors/formats-v1.json. Every vector in that file is run
// against isValidField in tests/formats.test.ts.

import { pathProblem } from "./paths";

export type FormatField =
  | "path"
  | "created"
  | "hash"
  | "key_id_gpg"
  | "key_id_pkcs7"
  | "size"
  | "manifest_id";

const HASH = /^(?:sha256:[a-f0-9]{64}|sha512:[a-f0-9]{128})$/;
const KEY_ID_GPG = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const KEY_ID_PKCS7 = /^[a-f0-9]{64}$/;
const MANIFEST_ID = /^urn:sha256:[a-f0-9]{64}$/;
const TIMESTAMP = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;

export function isLeapYear(year: number): boolean {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

/**
 * DPP timestamp: exactly YYYY-MM-DDTHH:MM:SSZ, a real calendar date, 1970 to 9999.
 * No offset, no fraction, no leap second, no lowercase t or z.
 */
export function isValidTimestamp(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const match = TIMESTAMP.exec(value);
  if (match === null) return false;
  const [year, month, day, hour, minute, second] = match.slice(1).map(Number);
  if (year < 1970 || year > 9999) return false;
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  return hour <= 23 && minute <= 59 && second <= 59;
}

export function isValidSize(value: unknown): boolean {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function isValidField(field: FormatField, value: unknown): boolean {
  switch (field) {
    case "path":
      return pathProblem(value) === null;
    case "created":
      return isValidTimestamp(value);
    case "hash":
      return typeof value === "string" && HASH.test(value);
    case "key_id_gpg":
      return typeof value === "string" && KEY_ID_GPG.test(value);
    case "key_id_pkcs7":
      return typeof value === "string" && KEY_ID_PKCS7.test(value);
    case "size":
      return isValidSize(value);
    case "manifest_id":
      return typeof value === "string" && MANIFEST_ID.test(value);
  }
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Strict RFC 4648 base64 with padding and no line breaks (spec, "Encodings"). */
export function isStrictBase64(value: unknown): boolean {
  return typeof value === "string" && BASE64.test(value);
}
