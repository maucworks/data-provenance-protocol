// Turns what the user picked or dropped into relative paths for verification.
// A folder that is picked or dropped is the delivery root: its own name is not
// part of the manifest paths. Files that are dropped loose keep their name.

import type { SuppliedFile } from "./verify";

/** Files from a file input. Folder selections keep their structure below the picked folder. */
export function filesFromInput(list: FileList | readonly File[]): SuppliedFile[] {
  return Array.from(list).map((file) => {
    const relative = file.webkitRelativePath || "";
    if (relative === "") return { path: file.name, blob: file };
    const parts = relative.split("/");
    return { path: parts.slice(1).join("/"), blob: file };
  });
}

function readAllEntries(reader: FileSystemDirectoryReader): Promise<FileSystemEntry[]> {
  return new Promise((resolve, reject) => {
    const collected: FileSystemEntry[] = [];
    const next = (): void => {
      reader.readEntries((batch) => {
        if (batch.length === 0) {
          resolve(collected);
          return;
        }
        collected.push(...batch);
        next();
      }, reject);
    };
    next();
  });
}

function fileOf(entry: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

async function walk(
  directory: FileSystemDirectoryEntry,
  base: string,
  out: SuppliedFile[],
): Promise<void> {
  for (const entry of await readAllEntries(directory.createReader())) {
    if (entry.isDirectory) {
      await walk(entry as FileSystemDirectoryEntry, `${base}${entry.name}/`, out);
    } else if (entry.isFile) {
      out.push({ path: base + entry.name, blob: await fileOf(entry as FileSystemFileEntry) });
    }
  }
}

/**
 * Entries of a drop. Must run synchronously inside the drop handler, because
 * the DataTransfer is only valid during the event; the returned entries can
 * be walked afterwards.
 */
export function entriesFromDrop(items: DataTransferItemList): (FileSystemEntry | File)[] {
  const out: (FileSystemEntry | File)[] = [];
  for (const item of Array.from(items)) {
    if (item.kind !== "file") continue;
    const entry = item.webkitGetAsEntry?.();
    if (entry) {
      out.push(entry);
    } else {
      const file = item.getAsFile();
      if (file) out.push(file);
    }
  }
  return out;
}

export async function filesFromEntries(entries: readonly (FileSystemEntry | File)[]): Promise<SuppliedFile[]> {
  const out: SuppliedFile[] = [];
  for (const entry of entries) {
    if (entry instanceof File) {
      out.push({ path: entry.name, blob: entry });
    } else if (entry.isDirectory) {
      await walk(entry as FileSystemDirectoryEntry, "", out);
    } else if (entry.isFile) {
      out.push({ path: entry.name, blob: await fileOf(entry as FileSystemFileEntry) });
    }
  }
  return out;
}
