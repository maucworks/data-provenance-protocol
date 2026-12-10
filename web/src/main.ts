import "@fontsource/inter";
import { entriesFromDrop, filesFromEntries, filesFromInput } from "./intake";
import {
  serializeReport,
  summarizeChecks,
  verifyDelivery,
  type Check,
  type Outcome,
  type Report,
  type SuppliedFile,
  type Verdict,
} from "./verify";
import { expandDeliveryZip, listedPaths, ZipIntakeError } from "./zip";

const OUTCOME_TEXT: Record<Outcome, string> = {
  pass: "Pass",
  fail: "Fail",
  unverifiable: "Not checked",
  "not-requested": "Not requested",
};

const OUTCOME_ICON: Record<Outcome, string> = {
  pass: "\u2713",
  fail: "\u2717",
  unverifiable: "?",
  "not-requested": "\u2013",
};

const VERDICT_TEXT: Record<Verdict, string> = {
  verified: "Verified: all checks passed.",
  failed: "Failed: at least one check failed.",
  incomplete:
    "Incomplete: no check failed, but some checks could not be performed in the browser.",
};

const VERDICT_ICON: Record<Verdict, string> = {
  verified: "\u2713",
  failed: "\u2717",
  incomplete: "?",
};

const VERDICT_EXPLANATION: Record<Verdict, string> = {
  verified: "The manifest and the supplied files agree.",
  failed:
    "The evidence does not match the manifest. Do not rely on this delivery until the cause is known.",
  incomplete:
    "Nothing was shown to be wrong, but this is not a full verification. The checks marked \"Not checked\" need the command-line tool.",
};

const MAX_DETAIL_LENGTH = 400;

interface State {
  manifest: SuppliedFile | null;
  files: SuppliedFile[];
  predecessors: SuppliedFile[];
  report: Report | null;
  run: number;
}

const state: State = {
  manifest: null,
  files: [],
  predecessors: [],
  report: null,
  run: 0,
};

function el<T extends HTMLElement>(id: string): T {
  const node = document.getElementById(id);
  if (node === null) throw new Error(`missing element #${id}`);
  return node as T;
}

function merge(current: readonly SuppliedFile[], added: readonly SuppliedFile[]): SuppliedFile[] {
  const byPath = new Map(current.map((file) => [file.path, file] as const));
  for (const file of added) byPath.set(file.path, file);
  return [...byPath.values()];
}

function describeBytes(bytes: number): string {
  return bytes < 1024 ? `${bytes} bytes` : `${(bytes / 1024).toFixed(1)} KiB`;
}

function renderFileList(): void {
  const list = el<HTMLUListElement>("file-list");
  list.replaceChildren(
    ...state.files.map((file) => {
      const item = document.createElement("li");
      const name = document.createElement("span");
      name.className = "check-label";
      name.textContent = file.path;
      const size = document.createElement("span");
      size.textContent = describeBytes(file.blob.size);
      item.append(name, size);
      return item;
    }),
  );
  el("files-status").textContent =
    state.files.length === 0
      ? "No files selected."
      : `${state.files.length} file(s) selected.`;
}

function renderInputs(): void {
  el("manifest-status").textContent =
    state.manifest === null
      ? "No manifest selected."
      : `Manifest: ${state.manifest.path} (${describeBytes(state.manifest.blob.size)})`;
  el("predecessor-status").textContent =
    state.predecessors.length === 0
      ? "No predecessor manifests selected."
      : `${state.predecessors.length} predecessor manifest(s) selected.`;
  renderFileList();
}

function renderChecks(checks: readonly Check[]): void {
  const list = el<HTMLUListElement>("checks");
  list.replaceChildren(
    ...checks.map((check) => {
      const item = document.createElement("li");
      const badge = document.createElement("span");
      badge.className = `badge badge-${check.outcome}`;
      const icon = document.createElement("span");
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = `${OUTCOME_ICON[check.outcome]} `;
      badge.append(icon, document.createTextNode(OUTCOME_TEXT[check.outcome]));
      const label = document.createElement("span");
      label.className = "check-label";
      label.textContent = check.label;
      item.append(badge, label);
      if (check.detail !== undefined) {
        const detail = document.createElement("p");
        detail.className = "check-detail";
        detail.textContent =
          check.detail.length > MAX_DETAIL_LENGTH
            ? `${check.detail.slice(0, MAX_DETAIL_LENGTH)}...`
            : check.detail;
        item.append(detail);
      }
      return item;
    }),
  );
}

function renderReport(report: Report | null): void {
  const verdict = el("verdict");
  const summary = el("verdict-summary");
  const explanation = el("verdict-explanation");
  const signerHeading = el("signer-heading");
  const signer = el("signer");
  const notes = el("notes");
  const download = el<HTMLButtonElement>("download-button");

  if (report === null) {
    verdict.className = "verdict";
    verdict.textContent = "Select a manifest to start.";
    summary.textContent = "";
    explanation.textContent = "";
    el("checks").replaceChildren();
    signerHeading.hidden = true;
    signer.textContent = "";
    notes.textContent = "";
    download.disabled = true;
    return;
  }

  const counts = summarizeChecks(report.checks);
  verdict.className = `verdict verdict-${report.outcome}`;
  verdict.textContent = `${VERDICT_ICON[report.outcome]} ${VERDICT_TEXT[report.outcome]}`;
  const parts = [
    `${counts.passed} passed`,
    `${counts.failed} failed`,
    `${counts.unchecked} not checked`,
  ];
  if (counts.notRequested > 0) parts.push(`${counts.notRequested} not requested`);
  summary.textContent = `Checks: ${parts.join(", ")}.`;
  explanation.textContent =
    counts.signatureOnly && report.outcome === "incomplete"
      ? "The manifest and the supplied files agree. The signature is the only part not checked here; run dpp verify to check it."
      : VERDICT_EXPLANATION[report.outcome];
  renderChecks(report.checks);

  signerHeading.hidden = report.signer === null;
  signer.textContent =
    report.signer === null
      ? ""
      : `${report.signer.signedBy ?? "(no signed_by)"} [${report.signer.backend} ${report.signer.keyId}]`;
  notes.textContent = report.notes.join(" ");
  download.disabled = false;
}

async function runVerification(): Promise<void> {
  const run = ++state.run;
  if (state.manifest === null) {
    state.report = null;
    renderReport(null);
    return;
  }
  el("verdict").textContent = "Verifying...";
  el("verdict").className = "verdict";
  const report = await verifyDelivery({
    manifest: state.manifest,
    files: state.files,
    predecessors: state.predecessors,
  });
  if (run !== state.run) return;
  state.report = report;
  renderReport(report);
}

function setManifest(files: readonly SuppliedFile[]): void {
  if (files.length > 0) {
    state.manifest = { path: files[0].path, blob: files[0].blob };
  }
  renderInputs();
  if (files.length > 1) {
    el("manifest-status").textContent = "Choose one manifest file. Only the first one is used.";
  }
  void runVerification();
}

function setFiles(files: readonly SuppliedFile[]): void {
  state.files = merge(state.files, files);
  renderInputs();
  void runVerification();
}

function setPredecessors(files: readonly SuppliedFile[]): void {
  state.predecessors = merge(state.predecessors, files);
  renderInputs();
  void runVerification();
}

async function setZip(zips: readonly File[]): Promise<void> {
  const status = el("zip-status");
  if (zips.length === 0) {
    status.textContent = "Choose a .zip delivery.";
    return;
  }
  if (zips.length > 1) {
    status.textContent = "Choose one ZIP at a time; only the first was used.";
  }
  let delivery;
  try {
    delivery = await expandDeliveryZip(zips[0]);
  } catch (error) {
    status.textContent =
      error instanceof ZipIntakeError ? error.message : "the ZIP could not be read";
    return;
  }
  state.manifest = delivery.manifest;
  state.files = merge(state.files, delivery.files);
  const listed = listedPaths(await delivery.manifest.blob.text());
  const covered =
    listed === null ? null : delivery.files.filter((file) => listed.has(file.path)).length;
  status.textContent =
    `${zips[0].name}: ${delivery.totalFiles} file(s), manifest found.` +
    (covered === null
      ? ""
      : ` ${covered} listed in the manifest; the rest is ignored.`);
  renderInputs();
  void runVerification();
}

function clearAll(): void {
  state.manifest = null;
  state.files = [];
  state.predecessors = [];
  state.report = null;
  for (const id of ["manifest-input", "files-input", "folder-input", "predecessor-input", "zip-input"]) {
    (el(id) as HTMLInputElement).value = "";
  }
  el("zip-status").textContent = "No ZIP selected.";
  renderInputs();
  renderReport(null);
  state.run++;
}

function downloadReport(): void {
  if (state.report === null) return;
  const blob = new Blob([serializeReport(state.report)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `dpp-verification-${state.report.manifest.replace(/[^A-Za-z0-9._-]/g, "_")}.json`;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function wireDropZone(zone: HTMLElement, onFiles: (files: SuppliedFile[]) => void, asFiles: boolean): void {
  zone.addEventListener("dragover", (event) => {
    event.preventDefault();
    zone.classList.add("is-over");
  });
  zone.addEventListener("dragleave", () => zone.classList.remove("is-over"));
  zone.addEventListener("drop", (event) => {
    event.preventDefault();
    zone.classList.remove("is-over");
    if (event.dataTransfer === null) return;
    const entries = entriesFromDrop(event.dataTransfer.items);
    void filesFromEntries(entries).then((files) => {
      if (asFiles) onFiles(files);
      else onFiles(files.slice(0, 1));
    });
  });
}

function init(): void {
  if (!globalThis.isSecureContext || globalThis.crypto?.subtle === undefined) {
    el("secure-context-warning").hidden = false;
    el("verdict").textContent = "Verification is unavailable: Web Crypto is not available in this context.";
    return;
  }

  el<HTMLInputElement>("manifest-input").addEventListener("change", (event) => {
    setManifest(filesFromInput((event.target as HTMLInputElement).files ?? []));
  });
  el<HTMLInputElement>("files-input").addEventListener("change", (event) => {
    setFiles(filesFromInput((event.target as HTMLInputElement).files ?? []));
  });
  el<HTMLInputElement>("folder-input").addEventListener("change", (event) => {
    setFiles(filesFromInput((event.target as HTMLInputElement).files ?? []));
  });
  el<HTMLInputElement>("predecessor-input").addEventListener("change", (event) => {
    setPredecessors(filesFromInput((event.target as HTMLInputElement).files ?? []));
  });
  el<HTMLInputElement>("zip-input").addEventListener("change", (event) => {
    const files = Array.from((event.target as HTMLInputElement).files ?? []);
    void setZip(files);
  });

  wireDropZone(document.querySelector<HTMLElement>('[data-zone="manifest"]')!, setManifest, false);
  wireDropZone(document.querySelector<HTMLElement>('[data-zone="files"]')!, setFiles, true);
  wireDropZone(
    document.querySelector<HTMLElement>('[data-zone="zip"]')!,
    (files) => {
      const zips = files
        .map((file) => file.blob)
        .filter((blob): blob is File => blob instanceof File);
      void setZip(zips);
    },
    true,
  );

  el("clear-button").addEventListener("click", clearAll);
  el("download-button").addEventListener("click", downloadReport);

  renderInputs();
  renderReport(null);
}

init();
