// Verification of a delivery in the browser (spec, "Verification", steps 1 to
// 7, and "Chaining"; semantics follow cli/src/dpp/cli.py).
//
// Every check has one of four outcomes:
//   pass           performed and succeeded,
//   fail           performed and the evidence is wrong,
//   unverifiable   could not be performed (here: a signature backend the page
//                  does not verify, or a supplied file that is missing),
//   not-requested  the caller did not ask for it (chain without predecessors);
//                  it does not affect the verdict.
// The verdict is "failed" if any check fails, "incomplete" if none fails but
// one is unverifiable, and "verified" otherwise. An unverifiable check is
// never turned into a pass.

import { computeManifestId } from "./canonical";
import { defaultFoldSource, type FoldTable } from "./casefold";
import { isStrictBase64, isValidField } from "./formats";
import { hashBlob, algorithmOf } from "./hash";
import { collisionKey, pathProblem } from "./paths";
import { parseStrictJson } from "./json";
import {
  COLLECTION_SCHEMA_ID,
  SERVER_SCHEMA_ID,
  schemaIdOf,
  validateManifestSchema,
} from "./schema";

export type Outcome = "pass" | "fail" | "unverifiable" | "not-requested";
export type Verdict = "verified" | "failed" | "incomplete";

export interface Check {
  readonly id: string;
  readonly label: string;
  readonly outcome: Outcome;
  readonly detail?: string;
}

export interface SignerInfo {
  /** Claimed by the manifest; shown as information, not as established identity. */
  readonly backend: string;
  readonly keyId: string;
  readonly signedBy: string | null;
}

export interface SuppliedFile {
  /** Relative path as it should match a manifest path (for example "meta/project.json"). */
  readonly path: string;
  readonly blob: Blob;
}

export interface DeliveryInput {
  readonly manifest: SuppliedFile;
  readonly files: readonly SuppliedFile[];
  readonly predecessors: readonly SuppliedFile[];
}

export interface Report {
  readonly manifest: string;
  readonly outcome: Verdict;
  readonly checks: readonly Check[];
  readonly signer: SignerInfo | null;
  readonly notes: readonly string[];
}

const MAX_CHAIN_DEPTH = 1000;
const SIGNATURE_BACKENDS = ["gpg", "sigstore", "pkcs7"] as const;

const UNVERIFIED_SIGNATURE: Record<string, string> = {
  gpg: "Not checked in the browser. GPG signatures are verified by the CLI only: dpp verify <manifest>. The signer shown below is what the manifest claims, not an established identity.",
  pkcs7: "Not checked in the browser. PKCS#7 signatures are verified by the CLI only: dpp verify <manifest>. The signer shown below is what the manifest claims, not an established identity.",
  sigstore: "Not checked: Sigstore verification is experimental and available in the CLI only.",
};

export function overallOutcome(checks: readonly Check[]): Verdict {
  if (checks.some((c) => c.outcome === "fail")) return "failed";
  if (checks.some((c) => c.outcome === "unverifiable")) return "incomplete";
  return "verified";
}

export interface CheckSummary {
  readonly passed: number;
  readonly failed: number;
  readonly unchecked: number;
  readonly notRequested: number;
  /**
   * True when nothing failed and every check that could not be performed is a
   * signature. The delivery (manifest and files) is then consistent, and the
   * signature is the only gap and the only reason the verdict is incomplete.
   */
  readonly signatureOnly: boolean;
}

export function summarizeChecks(checks: readonly Check[]): CheckSummary {
  const count = (outcome: Outcome): number =>
    checks.filter((check) => check.outcome === outcome).length;
  const failed = count("fail");
  return {
    passed: count("pass"),
    failed,
    unchecked: count("unverifiable"),
    notRequested: count("not-requested"),
    signatureOnly:
      failed === 0 &&
      checks.every((check) => check.outcome !== "unverifiable" || check.id.endsWith("signature")),
  };
}

type Parsed = { ok: true; value: Record<string, unknown> } | { ok: false; error: string };

export async function parseManifest(blob: Blob): Promise<Parsed> {
  const bytes = await blob.arrayBuffer();
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { ok: false, error: "the file is not valid UTF-8" };
  }
  let value: unknown;
  try {
    value = parseStrictJson(text);
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return { ok: false, error: "the top-level value is not a JSON object" };
  }
  return { ok: true, value: value as Record<string, unknown> };
}

function pass(id: string, label: string): Check {
  return { id, label, outcome: "pass" };
}

function fail(id: string, label: string, detail: string): Check {
  return { id, label, outcome: "fail", detail };
}

function unverifiable(id: string, label: string, detail: string): Check {
  return { id, label, outcome: "unverifiable", detail };
}

interface CoreResult {
  readonly checks: Check[];
  readonly schemaOk: boolean;
  readonly manifestId: string | null;
  readonly signer: SignerInfo | null;
}

/** Steps 2 to 4 of "Verification": schema, manifest_id and signature. */
async function coreChecks(manifest: Record<string, unknown>, prefix: string): Promise<CoreResult> {
  const checks: Check[] = [];
  const schemaError = validateManifestSchema(manifest);
  const schemaLabel = `${prefix}Schema (${String(schemaIdOf(manifest) ?? manifest.schema)})`;
  checks.push(
    schemaError === null
      ? pass(`${prefix}schema`, schemaLabel)
      : fail(`${prefix}schema`, schemaLabel, schemaError),
  );

  let manifestId: string | null = null;
  try {
    manifestId = await computeManifestId(manifest);
    const stated = manifest.manifest_id;
    checks.push(
      manifestId === stated
        ? pass(`${prefix}manifest_id`, `${prefix}manifest_id matches the canonical manifest`)
        : fail(
            `${prefix}manifest_id`,
            `${prefix}manifest_id matches the canonical manifest`,
            `recomputed ${manifestId} != stated ${String(stated)}`,
          ),
    );
  } catch (error) {
    checks.push(
      fail(
        `${prefix}manifest_id`,
        `${prefix}manifest_id matches the canonical manifest`,
        error instanceof Error ? error.message : String(error),
      ),
    );
  }

  let signer: SignerInfo | null = null;
  const signature = manifest.signature;
  if (signature !== null && typeof signature === "object" && !Array.isArray(signature)) {
    const sig = signature as Record<string, unknown>;
    const backend = typeof sig.backend === "string" ? sig.backend : String(sig.backend);
    const keyId = typeof sig.key_id === "string" ? sig.key_id : String(sig.key_id);
    signer = {
      backend,
      keyId,
      signedBy: typeof manifest.signed_by === "string" ? manifest.signed_by : null,
    };
    if (manifestId !== null) checks.push(signatureCheck(sig, backend, keyId, prefix));
  }

  return {
    checks,
    schemaOk: schemaError === null,
    manifestId,
    signer,
  };
}

function signatureCheck(
  sig: Record<string, unknown>,
  backend: string,
  keyId: string,
  prefix: string,
): Check {
  const id = `${prefix}signature`;
  const label = `${prefix}Signature (${backend}, key ${keyId})`;
  if (!(SIGNATURE_BACKENDS as readonly string[]).includes(backend)) {
    return fail(id, label, `unknown signature backend ${JSON.stringify(backend)}`);
  }
  if (backend === "gpg" && !isValidField("key_id_gpg", sig.key_id)) {
    return fail(id, label, "key_id is not a GPG fingerprint (40 or 64 lowercase hex characters)");
  }
  if (backend === "pkcs7" && !isValidField("key_id_pkcs7", sig.key_id)) {
    return fail(id, label, "key_id is not a PKCS#7 certificate fingerprint (64 lowercase hex characters)");
  }
  if (backend !== "sigstore" && !isStrictBase64(sig.value)) {
    return fail(id, label, "signature value is not strict base64");
  }
  return unverifiable(id, label, UNVERIFIED_SIGNATURE[backend]);
}

function sameFileKey(path: string): string {
  return path.normalize("NFC");
}

interface FileIndex {
  readonly byPath: Map<string, SuppliedFile[]>;
}

function indexFiles(files: readonly SuppliedFile[]): FileIndex {
  const byPath = new Map<string, SuppliedFile[]>();
  for (const file of files) {
    const key = sameFileKey(file.path);
    byPath.set(key, [...(byPath.get(key) ?? []), file]);
  }
  return { byPath };
}

async function hashCheck(
  id: string,
  label: string,
  blob: Blob,
  expected: string,
  declared: number | undefined,
): Promise<Check> {
  const algorithm = algorithmOf(expected);
  if (algorithm === null) return fail(id, label, "unsupported hash algorithm");
  const result = await hashBlob(blob, algorithm, declared);
  if (result.overLimit || (declared !== undefined && result.count !== declared)) {
    const got = result.overLimit ? `more than ${declared}` : String(result.count);
    return fail(id, label, `size mismatch: ${got} != ${declared}`);
  }
  if (result.digest !== expected) {
    return fail(id, label, `hash mismatch: ${result.digest} != ${expected}`);
  }
  return pass(id, label);
}

/** Step 5: vet every path first, then read each file once. */
async function artifactChecks(
  artifacts: readonly Record<string, unknown>[],
  files: FileIndex,
  table: FoldTable,
): Promise<Check[]> {
  const checks: Check[] = [];
  const problems = new Map<string, string>();
  const groups = new Map<string, string[]>();
  for (const artifact of artifacts) {
    const path = artifact.path as string;
    const problem = pathProblem(path);
    if (problem !== null) problems.set(path, problem);
    const key = table.size > 0 ? collisionKey(path, table) : sameFileKey(path);
    groups.set(key, [...(groups.get(key) ?? []), path]);
  }
  if (table.size === 0) {
    checks.push(
      unverifiable(
        "paths.collisions",
        "Artifact paths: no case-insensitive collisions",
        "the case-folding table is not available in this build; only exact duplicates were checked",
      ),
    );
  }
  for (const members of groups.values()) {
    if (members.length < 2) continue;
    const distinct = [...new Set(members)];
    for (const path of members) {
      problems.set(
        path,
        distinct.length === 1
          ? "duplicate path"
          : `path collides with another path (${distinct.sort().join(", ")})`,
      );
    }
  }

  for (const artifact of artifacts) {
    const path = artifact.path as string;
    const hash = artifact.hash as string;
    const size = artifact.size as number | undefined;
    const id = `artifact:${path}`;
    const label = `File: ${path}`;
    const problem = problems.get(path);
    if (problem !== undefined) {
      checks.push(fail(id, label, problem));
      continue;
    }
    const matches = files.byPath.get(sameFileKey(path)) ?? [];
    if (matches.length === 0) {
      checks.push(fail(id, label, "missing file: no supplied file has this path"));
    } else if (matches.length > 1) {
      checks.push(fail(id, label, "more than one supplied file has this path"));
    } else {
      checks.push(await hashCheck(id, label, matches[0].blob, hash, size));
    }
  }
  return checks;
}

/**
 * Collection manifests (spec, "Collection verification"). A source `name` is
 * the relative path of the supplied response body; names must be unique under
 * the path case-folding rule.
 */
async function sourceChecks(
  sources: readonly Record<string, unknown>[],
  files: FileIndex,
  table: FoldTable,
): Promise<Check[]> {
  const checks: Check[] = [];
  const keys = sources.map((source) => collisionKey(source.name as string, table));
  const counts = new Map<string, number>();
  for (const key of keys) counts.set(key, (counts.get(key) ?? 0) + 1);
  for (let index = 0; index < sources.length; index++) {
    const source = sources[index];
    const name = source.name as string;
    const id = `source:${name}`;
    const label = `Source: ${name}`;
    if ((counts.get(keys[index]) ?? 0) > 1) {
      checks.push(fail(id, label, "source name is duplicate; names must be unique under the path rules"));
      continue;
    }
    const pathIssue = pathProblem(name);
    if (pathIssue !== null) {
      checks.push(unverifiable(id, label, `source name is not a valid relative path: ${pathIssue}`));
      continue;
    }
    const matches = files.byPath.get(sameFileKey(name)) ?? [];
    if (matches.length === 0) {
      checks.push(
        unverifiable(id, label, "response body not supplied: no file with the source name was supplied"),
      );
    } else if (matches.length > 1) {
      checks.push(fail(id, label, "more than one supplied file has the source name"));
    } else {
      checks.push(
        await hashCheck(
          id,
          label,
          matches[0].blob,
          source.response_hash as string,
          source.response_size as number | undefined,
        ),
      );
    }
    if ("server_manifest" in source) {
      checks.push(
        unverifiable(
          `${id}:server_manifest`,
          `Source server manifest: ${name}`,
          "not checked in the browser; use dpp verify with --server-manifest",
        ),
      );
    }
  }
  return checks;
}

const MAX_SHOWN = 24;

function shortId(id: string): string {
  return id.length > MAX_SHOWN ? `${id.slice(0, MAX_SHOWN)}...` : id;
}

/** Chaining (spec, "Chaining"): only run when predecessor manifests are supplied. */
async function chainChecks(
  manifest: Record<string, unknown>,
  manifestId: string | null,
  predecessors: readonly SuppliedFile[],
): Promise<Check[]> {
  const checks: Check[] = [];
  const known = new Map<string, Record<string, unknown>>();
  for (const file of predecessors) {
    const parsed = await parseManifest(file.blob);
    if (!parsed.ok) {
      checks.push(fail(`predecessor-file:${file.path}`, `Predecessor file: ${file.path}`, parsed.error));
      continue;
    }
    try {
      const id = await computeManifestId(parsed.value);
      if (!known.has(id)) known.set(id, parsed.value);
    } catch {
      // A predecessor whose id cannot be computed can never be matched.
    }
  }

  const seen = new Set<string>();
  let current = manifest;
  let currentId = manifestId;
  for (let depth = 0; depth <= MAX_CHAIN_DEPTH; depth++) {
    const target = current.supersedes;
    if (target === undefined || target === null) {
      checks.push(pass("chain", `Chain (supersedes): ends after ${depth} predecessor(s)`));
      return checks;
    }
    if (typeof target !== "string") {
      checks.push(fail("chain", "Chain (supersedes)", "supersedes is not a string"));
      return checks;
    }
    const id = `predecessor:${target}`;
    const label = `Predecessor ${shortId(target)}`;
    if (seen.has(target) || target === currentId) {
      checks.push(fail(id, label, "cycle in supersedes chain"));
      return checks;
    }
    seen.add(target);
    const predecessor = known.get(target);
    if (predecessor === undefined) {
      checks.push(unverifiable(id, label, "predecessor manifest not supplied"));
      return checks;
    }
    if (predecessor.schema !== SERVER_SCHEMA_ID) {
      checks.push(fail(id, label, "predecessor is not a dpp/1.0 manifest"));
      return checks;
    }
    const core = await coreChecks(predecessor, `${label}: `);
    checks.push(...core.checks);
    if (core.checks.some((c) => c.outcome === "fail")) return checks;
    current = predecessor;
    currentId = target;
  }
  checks.push(fail("chain", "Chain (supersedes)", `chain longer than ${MAX_CHAIN_DEPTH}`));
  return checks;
}

export async function verifyDelivery(
  input: DeliveryInput,
  table: FoldTable = defaultFoldSource.table,
): Promise<Report> {
  const checks: Check[] = [];
  const notes: string[] = [];
  const name = input.manifest.path;

  const parsed = await parseManifest(input.manifest.blob);
  if (!parsed.ok) {
    checks.push(fail("manifest.parse", "Manifest is strict JSON (UTF-8, no byte order mark, no duplicate keys)", parsed.error));
    return { manifest: name, outcome: overallOutcome(checks), checks, signer: null, notes };
  }
  checks.push(pass("manifest.parse", "Manifest is strict JSON (UTF-8, no byte order mark, no duplicate keys)"));

  const manifest = parsed.value;
  const core = await coreChecks(manifest, "");
  checks.push(...core.checks);

  const referenced = new Set<string>();
  const files = indexFiles(input.files);
  if (core.schemaOk) {
    if (schemaIdOf(manifest) === SERVER_SCHEMA_ID) {
      const artifacts = manifest.artifacts as Record<string, unknown>[];
      for (const artifact of artifacts) referenced.add(sameFileKey(artifact.path as string));
      checks.push(...(await artifactChecks(artifacts, files, table)));
      if (input.predecessors.length === 0) {
        checks.push({
          id: "chain",
          label: "Chain (supersedes)",
          outcome: "not-requested",
          detail: "not requested: no predecessor manifests were supplied",
        });
      } else {
        checks.push(...(await chainChecks(manifest, core.manifestId, input.predecessors)));
      }
    } else if (schemaIdOf(manifest) === COLLECTION_SCHEMA_ID) {
      const sources = manifest.sources as Record<string, unknown>[];
      for (const source of sources) referenced.add(sameFileKey(source.name as string));
      checks.push(...(await sourceChecks(sources, files, table)));
    }
  }

  const unused = input.files.filter((f) => !referenced.has(sameFileKey(f.path))).map((f) => f.path);
  if (unused.length > 0) {
    notes.push(`Supplied but not referenced by the manifest (ignored): ${unused.join(", ")}`);
  }

  return {
    manifest: name,
    outcome: overallOutcome(checks),
    checks,
    signer: core.signer,
    notes,
  };
}

/** The downloadable result. Contains no file contents, only names and outcomes. */
export function serializeReport(report: Report, generatedAt: Date = new Date()): string {
  return JSON.stringify(
    {
      format: "dpp-web-report/1",
      generated_at: generatedAt.toISOString(),
      manifest: report.manifest,
      outcome: report.outcome,
      checks: report.checks.map((check) => ({
        id: check.id,
        label: check.label,
        outcome: check.outcome,
        ...(check.detail !== undefined ? { detail: check.detail } : {}),
      })),
      signer: report.signer,
      notes: report.notes,
    },
    null,
    2,
  );
}
