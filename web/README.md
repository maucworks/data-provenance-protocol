# DPP web verification demo

A static page that verifies a Data Provenance Protocol (DPP) delivery in the
browser. Drop in a manifest and the files it describes, and the page checks
that the files match the manifest and that the manifest is internally
consistent. Verification uses the Web Crypto API. Nothing is uploaded.

This is the verify-only part of the DPP ecosystem. Signing and manifest
generation are not in the browser. The command-line tool (`cli/`, `dpp verify`)
is the complete verifier.

The demo is published at
<https://maucworks.github.io/data-provenance-protocol/>. Every push to
`main` builds it and deploys it through the `pages` job in
`.github/workflows/ci.yml`.

Licence: MIT (see `LICENSE`). The specification and the shared test vectors
in `../spec/` are CC0 and keep their own terms.

## What it does

1. Parses the manifest as strict JSON: UTF-8, no byte order mark, no duplicate
   object keys, no lone surrogates, no integer outside the safe range.
2. Validates the manifest against the schema named by its `schema` field
   (`dpp/1.0` or `dpp-collection/1.0`). The schemas come from `../spec/`.
   The timestamp rule (`YYYY-MM-DDTHH:MM:SSZ`, real calendar date, 1970 to
   9999) is checked in code as well.
3. Recomputes `manifest_id` as `urn:sha256:` + SHA-256 of the RFC 8785 (JCS)
   canonical manifest, without `signature` and `manifest_id`.
4. For each artifact: checks the path rules (no absolute or `.`/`..` segments,
   forbidden characters, Windows device names, NFC, 1024 bytes in total, 255
   per segment), checks for collisions under full Unicode case folding, reads
   the matching file once, and compares its hash (`sha256` or `sha512`) and
   its size. The page reads at most `size + 1` bytes of a file.
5. For a collection manifest: checks each source whose response body is
   supplied (a file named like the source), and its `response_size`.
6. For chaining: when predecessor manifests are supplied, follows `supersedes`
   and runs the same core checks on each predecessor.
7. Shows every check with its outcome, and offers the result as a JSON
   download. The download contains names and outcomes only, never file
   contents.

## What it does not do

- It does not verify GPG, PKCS#7 or Sigstore signatures. Their status is
  **not checked** (see below).
- It does not check trust. A valid signature shows which key or certificate
  was used. Whether to trust that signer is a decision for the recipient.
- It does not check whether a manifest is the latest version.
- It does not generate or sign manifests.
- It does not talk to any server during verification. It makes no requests
  after the page has loaded.

## Outcomes

Each check has one outcome: **pass**, **fail**, **not checked** (the check
could not be performed, the spec's "unverifiable"), or **not requested** (for
example chaining when no predecessors were supplied; it does not affect the
verdict).

The verdict follows the CLI's rule:

- **Failed** if any check fails.
- **Incomplete** if no check fails but at least one is not checked.
- **Verified** otherwise.

Because signatures are never checked in the browser, a signed manifest
cannot reach **Verified** here. That is intended: the page does not turn an
unchecked signature into a pass.

### How to read the result

The result has two layers: the overall verdict, and the check list below it.
The line under the verdict counts passed, failed, not-checked and
not-requested checks. The list shows each check with its outcome and, when
it failed or could not be performed, the reason.

For the signed manifest in `spec/examples/`, every check passes except
`Signature`, which is not checked in the browser. The overall verdict is
**Incomplete**, but the manifest and the supplied files are consistent. The
explanation says so, and the check list shows which part is missing. This is
the intended result: the page never turns an unchecked signature into a
pass. Run `dpp verify` to check the signature.

### Signature statuses

| Backend | Status in this page | Where it is checked |
|---|---|---|
| `gpg` | not checked: GPG signatures are verified by the CLI only | `dpp verify <manifest>` |
| `pkcs7` | not checked: PKCS#7 signatures are verified by the CLI only | `dpp verify <manifest>` |
| `sigstore` | not checked: experimental, CLI only | `dpp verify <manifest>` |

The page still checks the shape of each signature object: the backend
identifier, the `key_id` rule for the backend, and that `value` is strict
base64 for `gpg` and `pkcs7`. A malformed value is a **fail**.

## Matching files to the manifest

Browsers do not give a page a file system, only the files the user selects.
The page therefore treats the files as a set and matches them by relative
path:

- Choose files, or choose a folder, or drop files or folders. A folder is the
  delivery root: its own name is not part of the path, so `delivery/meta/project.json`
  is matched as `meta/project.json`.
- A file that is not referenced by the manifest is listed as a note and
  ignored.
- A missing file is a **fail**.
- For a collection manifest, a source's `name` is also the relative path of
  the supplied response body. Names must be unique under the path
  case-folding rule. A duplicate name is a **fail**; a name that is not a
  valid relative path is **not checked**, because it cannot be matched by
  name.
- The symbolic-link rule of the specification cannot apply to blobs. The page
  never follows links, because it never sees a file system.

### Delivery ZIP

A delivery ZIP (for example a configurator export or an onderlegger
delivery) can be dropped on section 0 instead of assembling the files by
hand. The ZIP is opened locally in the browser; nothing is uploaded:

- The manifest must be `manifest.json` at the root of the ZIP. Nested
  manifests are treated as ordinary unmatched files.
- Entries map by their ZIP path, exactly like supplied files. Missing
  entries fail the same way.
- Extra entries the manifest does not list are ignored; the page reports
  how many of the ZIP's files the manifest covers.
- Unsafe entry names (absolute paths, drive letters, `..` segments) fail
  the whole ZIP. Nested ZIPs are treated as opaque files, never recursed
  into. Size and entry-count caps blunt zip bombs; the limits are wide
  enough for real deliveries (a few MB) with large margin.
- Unpacking runs on the main thread (no Web Workers), so the
  no-network-during-verification guarantee and the CSP are unaffected.

## Running

Requirements: Node.js 22 LTS (pinned in `../.node-version`). The page needs a
secure context for Web Crypto: `https://` or `localhost`. Opening
`index.html` from disk (`file://`) does not work.

```sh
npm ci           # install from package-lock.json
npm run dev      # local development server
npm test         # Vitest test suite
npm run build    # type check, then build into dist/
npm run preview  # serve dist/ locally
```

`npm run build` writes `dist/` (both `index.html` and `explainer.html`,
each with SRI on its own assets). Deploy the contents of `dist/` to any static
host over HTTPS (GitHub Pages in the plan).

## Explainer page

`explainer.html` ("Why DPP?") is a static companion page: the 30-second
animation (`src/explainer.ts`, storyboard in `explainer/STORYBOARD.md`),
a full-text transcript, and a link into the demo. Same CSP, SRI and
no-network discipline as the demo; the security suite checks both pages.

## Tests

`npm test` runs Vitest. The suite reads the shared fixtures directly from
`../spec/` and checks:

- every vector in `spec/testvectors/canonicalization-v1.json` (canonical
  strings and `manifest_id`), including the manifest vectors;
- every accept and reject vector in `spec/testvectors/formats-v1.json`;
- every key and collision pair in `spec/testvectors/casefold-v1.json`, and
  that `casefold-15.0.0.json` matches the official `CaseFolding-15.0.0.txt`;
- the shipped examples in `spec/examples/` (the server-side manifest with its
  files verifies with no failing check; the negative examples fail);
- the strict JSON parser, path rules, hashing (including the `size + 1` read
  limit), the verdict rule, chaining, and collection sources;
- that no source file uses a network API, and that both `index.html` and
  `explainer.html` have the CSP and no inline script or style.

## Content Security Policy

`index.html` sets this policy with a `<meta>` element:

```
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'
```

- There is no inline script or style, and no `'unsafe-eval'`. The schema
  validators are generated at build time (Ajv standalone mode), because Ajv's
  normal compile step uses `new Function`.
- `connect-src 'none'` blocks `fetch`, XHR and WebSocket.
- A `<meta>` element cannot set `frame-ancestors`. Set it as an HTTP header
  if the host allows it.

### Subresource Integrity

After the build, `plugins/sri.ts` adds an `integrity` attribute (sha384) to
the page's own script and stylesheet tags in `dist/index.html`. A tampered
bundle then does not run. The integrity values are computed on the built files.

## Shared test vectors with the CLI

The vectors live in one place, `../spec/testvectors/`, and both the CLI and
this page use them.

- The tests read them from `../spec/testvectors/` directly.
- `scripts/sync-vectors.mjs` copies the spec JSON files and the
  testvectors into `public/spec/` before a dev or production build,
  so the built site serves them at exactly the URLs their `$id`
  fields name. The copy is generated, is gitignored, and is never
  edited.
- `src/casefold.ts` loads `casefold-15.0.0.json` (generated by
  `spec/testvectors/generate_casefold.py`) at build time through
  `import.meta.glob`. If that file were absent it would fall back to the
  official `CaseFolding-15.0.0.txt`.
- The schemas are compiled from `../spec/*.json` by
  `scripts/generate-validators.mjs`. Nothing is copied by hand.

## Project layout

```
index.html                 page and CSP
src/main.ts                user interface
src/verify.ts              verification pipeline and verdict
src/json.ts                strict JSON parser
src/canonical.ts           RFC 8785 canonicalization and manifest_id
src/formats.ts             field formats (timestamp, hash, key_id, size)
src/paths.ts               artifact path rules and collision key
src/casefold.ts            case folding table
src/hash.ts                hashing with bounded reads
src/schema.ts              schema validation (generated validators)
src/intake.ts              files from pickers and drag and drop
src/generated/             generated by scripts/generate-validators.mjs (not committed)
scripts/                   vector sync and validator generation
plugins/sri.ts             Subresource Integrity for the build
tests/                     Vitest suite
```

## Browser support

Targets: current and previous Firefox, Chrome, Edge and Safari. The page
needs `crypto.subtle`, `Blob.arrayBuffer`, `TextDecoder` with `fatal`, and
`webkitGetAsEntry` for folder drops. Where a feature is missing the page says
so instead of failing silently.

## Acceptance measurements (3 Dec 2026)

- Lighthouse 12.x (Chromium, local build over plain HTTP):
  accessibility **100**, best practices **100**. The single earlier
  deduction was a missing favicon; the page now ships an inline SVG
  icon (no extra request, allowed by `img-src 'self' data:`).
- No-network check: `web/scripts/netcheck.mjs` (Playwright, manual:
  see its header for the one-off setup) loads the built page,
  supplies a manifest and files through the file inputs, waits for
  the verdict, and fails on any request after page load. Result 3 Dec:
  **no requests**. (`connect-src 'none'` would block them anyway;
  the check proves none are attempted.)
- Headers: GitHub Pages can only send the CSP as a meta tag, so
  `frame-ancestors`, HSTS, `X-Content-Type-Options` and
  `Permissions-Policy` are missing there by construction. The
  `web/deploy/` mirror (nginx image on GHCR, `ghcr.io/maucworks/dpp-web`)
  sends the full set; run it against internet.nl after the author
  deploys it and record the result here.
