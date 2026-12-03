---
title: Data Provenance Protocol
abbrev: DPP
docname: draft-dpp-data-provenance-00
submissiontype: IETF
category: info
ipr: trust200902
area: Security
keyword: [provenance, integrity, signature, manifest, JSON]
stand_alone: yes
pi: [toc, sortrefs, symrefs]
author:
 - ins: S. Boer
   name: Sander Boer
   org: MAUC
   street: Schiekade 830
   city: Rotterdam
   code: 3032 AL
   country: Netherlands
   email: info@mauc.nl
normative:
  RFC2119:
  RFC3339:
  RFC4648:
  RFC5652:
  RFC6234:
  RFC7493:
  RFC8174:
  RFC8259:
  RFC8785:
  RFC9580:
---

<!-- Generated from dpp-specification.org by build-draft.py. Do not edit. -->

--- abstract

The Data Provenance Protocol (DPP) lets a party show that a body of data comes from a named source, has not changed, and belongs to a given delivery. A JSON manifest lists the data files with their hashes, carries one detached signature, and travels next to the data. Verification needs the manifest, the data, and the signer's public key. It needs no server and no connection to the source. The protocol is independent of any data domain, and independent of the signing backend.

--- middle

# Protocol overview

Data Provenance Protocol (DPP) is a domain-independent protocol for cryptographically verifiable data provenance on the internet. It defines:

-   A manifest format (JSON) for declaring data origin and integrity
-   A signing procedure supporting multiple backends
-   Verification semantics that work offline
-   A domain extension model without protocol changes
-   An optional chaining mechanism for provenance chains

DPP is self-contained: a manifest travels with the data. Verification requires the manifest, the data, and the signer's public key: no server, no platform, no live connection to the source.

## Requirements language

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT" and "MAY" in this document are to be interpreted as described in BCP 14 {{RFC2119}} {{RFC8174}}, when and only when they appear in all capitals.

## Design principles

1.  Domain independence: no hardcoded fields, no domain-specific types
2.  Self-contained verification: manifest + data + key is sufficient
3.  Backend agnostic: supports GPG, Sigstore, PKCS#7, future backends
4.  Extensible: domain extensions without core protocol changes
5.  Offline-first: verification works years after signing, source offline

## Two modes

| Mode        | What it proves                                | Who signs      |
|-------------|-----------------------------------------------|----------------|
| Server-side | "This data comes from source X"               | Data provider  |
| Client-side | "This is what I received from source Y, at T" | Data collector |

# Manifest format

A DPP manifest is a JSON document ({{RFC8259}}) with the following structure. The values are illustrative and abbreviated; the "Worked example" in the appendices is complete and can be recomputed:

~~~ json
{
  "schema": "dpp/1.0",
  "manifest_id": "urn:sha256:a1b2c3d4...",
  "created": "2026-09-01T10:00:00Z",
  "domain": "bim-ifc/1.0",
  "description": "IFC delivery for project Kantoorpark Zuid",
  "artifacts": [
    {
      "path": "model.ifc",
      "hash": "sha256:d4e5f6a7b8c9...",
      "size": 4821033
    }
  ],
  "metadata": {},
  "extensions": {},
  "supersedes": null,
  "signed_by": "Sander Boer <sanderboer@mauc.nl>",
  "signature": {
    "backend": "gpg",
    "key_id": "ABCD1234...",
    "value": "base64-encoded-signature"
  }
}
~~~

## Required fields

| Field | Type | Description |
|----|----|----|
| schema | string | Schema version identifier (`dpp/1.0`) |
| manifest_id | string | URN with hash of the manifest (excluding signature and manifest_id) |
| created | string ({{RFC3339}}, UTC) | Manifest creation timestamp (see "Timestamps") |
| artifacts | array of artifact | List of data files covered by this manifest |
| signed_by | string | Identifier of the signing entity (a free-form claim, see below) |
| signature | signature object | Cryptographic signature over the canonical manifest |

`signed_by` is a free-form claim by the manifest author, not an established identity: it MAY be any string, and it does not have to match the signing key. A verifier MUST report it as claimed and MUST NOT treat it as proof of who signed (see "Key identity and trust").

## Optional fields

| Field | Type | Description |
|----|----|----|
| domain | string | Domain schema identifier for domain extensions |
| description | string | Human-readable description of the delivery |
| metadata | object | Arbitrary key-value metadata |
| extensions | object | Domain-specific extensions (see domain model) |
| supersedes | string or null | Hash of the manifest this one supersedes (chaining); `null` for a standalone manifest |

## Artifact object

`artifacts` is an array of artifact objects, one per file. The protocol sets no limit on the number of entries; a verifier processes every one.

| Field | Type   | Description                                 |
|-------|--------|---------------------------------------------|
| path  | string | Relative path within the delivery           |
| hash  | string | Hash algorithm and value (`algo:hex`)       |
| size  | int    | File size in bytes, 0 to 2\^53-1 (optional) |

### Artifact paths

`path` is a relative path of one or more segments separated by `/`. Every segment MUST be non-empty. A path MUST NOT contain:

-   a leading `/`, an empty segment (`//`), or a segment equal to `.` or `..`,
-   the characters `\`, `:`, `*`, `?`, `"`, `<`, `>` or `|`,
-   control characters (U+0000 to U+001F) or DEL (U+007F),
-   a segment that ends in `.` or a space,
-   a segment whose name before its first `.` equals a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`), in any letter case.

A path MUST be in Unicode Normalization Form C, MUST NOT exceed 1024 bytes in UTF-8, and no segment may exceed 255 bytes in UTF-8. Lengths are counted in bytes because file systems limit names in bytes or in UTF-16 code units, not in characters.

Within one manifest, no two paths may collide. Two paths collide when their keys are equal, where the key of a path is

~~~
key(path) = NFC(fold(NFC(path)))
~~~

and `fold` is full Unicode case folding with the statuses C and F of the CaseFolding data file for Unicode 15.0.0 (`CaseFolding-15.0.0.txt`, SHA-256 `cdd49e55eae3bbf1f0a3f6580c974a0263cb86a6a08daa10fbf705b4808a56f7`). Status S (simple) and T (Turkic) are not used. The result of folding is normalized to NFC again, because some folded targets are not in NFC (for example U+1E96 folds to `h` followed by U+0331). Keys are compared as exact code point sequences. The mapping is published as `spec/testvectors/casefold-15.0.0.json`, derived from that file. An implementation MUST apply this table and MUST NOT use the case folding of its runtime library, because runtimes ship different Unicode data. Both members of a colliding pair fail, because either could overwrite the other on a case-insensitive file system.

The characters `\`, `:`, `*`, `?`, `"`, `<`, `>` and `|` are excluded because they are path separators or reserved on Windows, where `:` also introduces drive letters and NTFS alternate data streams. A name that needs them, such as an ISO timestamp, must be written without them (`2026-09-01T1000Z`).

The schemas enforce the character rules. NFC, the byte lengths, and the uniqueness rules are verifier checks. A verifier MUST vet every path of a manifest before it reads any file.

A verifier MUST open each path relative to the delivery root without following a symbolic link in any component, and MUST fail the artifact if a component is a symbolic link, whether it points outside the root or not. It MUST read from nothing but a regular file. Check and open MUST be one operation: a verifier that first tests a path and then opens it can be raced by a change to the file system in between (on POSIX systems, open every component with `O_NOFOLLOW` relative to the directory handle of the previous one). Where the delivery arrives as supplied files rather than a file system (for example a browser receiving blobs), there are no links to follow and this rule is vacuous; path vetting, byte counting and matching by exact path still apply, and a name with no supplied file fails.

### Artifact size

`size` is the number of bytes in the file as stored: a number whose value is a non-negative integer no greater than 2\^53 - 1. The values `6`, `6.0` and `6e0` are therefore the same value and canonicalize to the same bytes. `response_size` follows the same rule. `size` is compared with the number of bytes the verifier actually read while hashing, not with a size reported by the file system. A verifier MUST NOT read more than `size` + 1 bytes of a file; reading that last byte already proves the mismatch.

### Encodings

-   Hash values are lowercase hexadecimal in ASCII: 64 characters for `sha256` and 128 for `sha512`. The algorithm name is lowercase. A hash covers the raw bytes of the file, with no newline conversion.
-   Base64 values (`signature.value` for `gpg` and `pkcs7`) use the standard alphabet of {{RFC4648}} section 4, with padding, and without line breaks or other characters. A verifier MUST reject a value that does not decode strictly.
-   Key identifiers (`key_id`) are lowercase hexadecimal.
-   A manifest is UTF-8 without a byte order mark.

## Signature object

| Field   | Type   | Description                                               |
|---------|--------|-----------------------------------------------------------|
| backend | string | Signing backend (`gpg`, `sigstore`, `pkcs7`)              |
| key_id  | string | Identifier of the signing key                             |
| value   | string | Signature; base64 for `gpg` and `pkcs7`, see each backend |

## Timestamps

`created` and `fetch_time` have exactly one form, in UTC:

~~~
YYYY-MM-DDTHH:MM:SSZ        for example 2026-09-01T10:00:00Z
~~~

This is a restricted profile of {{RFC3339}} `date-time`, written in ASCII (digits `0x30` to `0x39`, and the characters `-`, `:`, `T`, `Z`). It does not allow:

-   an offset such as `+02:00` (local time is never recorded),
-   fractional seconds (`10:00:00Z` and `10:00:00.000Z` are one instant with two byte sequences; DPP allows one),
-   lowercase `t` or `z`, a space instead of `T`, or a missing `Z`,
-   the leap-second value `60` in the seconds field,
-   years before 1970 or after 9999.

Month, day, hour, minute and second MUST be in range for their calendar. The schemas enforce the ranges, including the number of days of each month, except for 29 February in a year that is not a leap year. A verifier MUST reject that date, and MUST reject any value that does not match this form, whether or not it implements JSON Schema `format` assertions. A timestamp is never converted to a number of seconds since 1970 for verification, so the limits of a 32-bit `time_t` do not apply.

Timestamps are claims by the signer; a manifest alone does not prove when it was created.

## Manifest hash calculation

The `manifest_id` is computed as:

~~~
manifest_id = "urn:sha256:" + SHA-256(canonical_manifest)
~~~

Where `SHA-256` is the hash function of {{RFC6234}} and `canonical_manifest` is the full manifest JSON **excluding** the `signature` field and the `manifest_id` field, serialized with the JSON Canonicalization Scheme (JCS), {{RFC8785}}, and encoded as UTF-8. In short, JCS prescribes:

-   object keys sorted recursively by UTF-16 code units (not by Unicode code point: U+1F600 sorts before U+FB33),
-   no insignificant whitespace,
-   strings escaped as in ECMAScript `JSON.stringify`: `\"`, `\\`, `\b \f \n \r \t`, other control characters below U+0020 as lowercase `\u00xx`; every other character, including `/`, U+007F, U+2028 and non-ASCII text, is emitted unescaped,
-   numbers serialized as ECMAScript `Number.prototype.toString` (shortest round-trip digits; `1e+21`, `1e-7`, `100`; `-0` becomes `0`).

Numbers are interpreted as IEEE 754 double-precision values ({{RFC7493}}). DPP restricts JCS input further. A manifest MUST NOT contain:

-   an integer token whose absolute value exceeds 2\^53 - 1,
-   a non-finite number,
-   a string with a lone surrogate,
-   duplicate object keys.

An integer token is a number written without a fraction and without an exponent (for example `42`, `-7`, `0`). A number with a fraction or an exponent (`1.0`, `6e0`, `1e21`) is not an integer token: it MUST be a finite IEEE 754 double and is canonicalized as {{RFC8785}} requires. Thus `1e21` and `1e30` are valid, and `9007199254740992` is not.

Duplicate keys and lone surrogates are judged after JSON unescaping, and apply to object keys as well as string values. A manifest file MUST be encoded as UTF-8 without a byte order mark. A verifier MUST reject such a manifest. Implementations in languages that distinguish integers from floats MUST treat `1.0` and `1` as the same number (both serialize as `1`).

`manifest_id` is a derived field: it is never part of its own preimage. Removing or replacing the `signature` does not change the `manifest_id`; changing any other field (except `manifest_id` itself) does.

The canonical serialization is the byte string that is hashed. Any deviation (key order, whitespace, escaping, number format) yields a different hash and breaks verification. The shared test vectors (`canonicalization-v1.json`) are normative for edge cases; an implementation MUST reproduce all of them.

# Signing

DPP supports three signing backends. A manifest carries exactly one signature (see "One signature per manifest").

A signature is computed over the `canonical_manifest` byte string: the same serialization used for `manifest_id`, i.e. excluding the `signature` and `manifest_id` fields but including `signed_by`. The signer proceeds in this order:

1.  Fill in all fields, including `signed_by`.
2.  Compute the `canonical_manifest` bytes.
3.  Sign those bytes with the chosen backend.
4.  Store the result in the `signature` object.
5.  Compute `manifest_id` from the canonical bytes of step 2.

Because `signature` and `manifest_id` are not part of the signed bytes, steps 4 and 5 do not invalidate the signature.

## Key identity and trust

`signature.key_id` is a **claim** made by the manifest, not proof. A verifier first checks that the signature is valid over the canonical bytes and that the signing key matches `key_id`. Whether that key or identity is acceptable is a separate decision that belongs to the recipient (a key it already trusts, a pinned fingerprint, a trust policy), obtained out of band. DPP does not prescribe key management.

A verifier MUST report the signing identity it established, so the recipient can apply its own policy. A signature that is valid but whose key the recipient has no basis to trust is a valid signature from an unknown signer, not a failure and not an endorsement.

## GPG (GnuPG)

Uses OpenPGP keys. The signer's public key is distributed out of band (WKD, keyserver, direct exchange).

-   `value`: base64 of an ASCII-armored **detached** OpenPGP signature ({{RFC9580}}) over the canonical bytes.
-   `key_id`: the fingerprint, in hexadecimal, of the key that made the signature. This is the signing key itself, which may be a subkey, and not the fingerprint of its primary key. It has 40 characters (OpenPGP v4 keys) or 64 characters (v6 keys). Short and long key IDs MUST NOT be used (they can be forged by collision). It is written in lowercase hexadecimal. A verifier MUST reject a signature whose signing-key fingerprint differs from `key_id`, or when no fingerprint can be established.
-   The signature digest MUST be SHA-256 or stronger.
-   A signature made by an expired or revoked key is a **fail** when the verifier can see the expiry or revocation. Whether to accept it nonetheless is a matter of trust policy.
-   Obtaining the public key is out of band. A verifier that does not have it reports **unverifiable**.

## PKCS#7 (X.509)

Uses X.509 certificates from a PKI hierarchy. Suitable for organizations with existing PKI infrastructure (governments, construction companies).

-   `value`: base64 of a DER-encoded CMS `SignedData` structure ({{RFC5652}}, PKCS#7), **detached**, with the signer certificate embedded, over the canonical bytes.
-   `key_id`: the SHA-256 fingerprint of the DER-encoded signer certificate, 64 lowercase hexadecimal characters, compared in full. A verifier MUST reject a signature whose embedded certificate fingerprint differs from `key_id`, and MUST reject an empty `key_id`.
-   The signature digest MUST be SHA-256 or stronger.

Verification checks the cryptographic signature against the embedded certificate. Validating the certificate chain, validity period and revocation is a matter of trust policy (see "Key identity and trust") and is not required for conformance. Without a `key_id` known to the recipient, a PKCS#7 signature proves only that the bytes belong to the embedded certificate, not who holds it.

## Sigstore (keyless), informative

This section is informative. Sigstore is not part of conformance in v1.0; the `sigstore` backend identifier is reserved in the schemas so that manifests using it validate. A later version will make it normative.

Sigstore uses OIDC authentication with short-lived certificates and a transparency log (Rekor). The signer authenticates via OIDC (Google, GitHub, Microsoft), a Fulcio CA issues a short-lived certificate, and the signing event is logged in Rekor's append-only log.

Intended shape of a future normative definition:

-   `value`: a Sigstore bundle (JSON, version 0.3 or later) as a string, not base64.
-   `key_id`: `<identity>|<issuer>`, where the identity is the SAN of the Fulcio certificate and the issuer is its OIDC issuer, both read from the certificate. It is a claim; the recipient's trust policy decides which identities are acceptable (see "Key identity and trust").
-   Because the certificate lives only minutes, later verification relies on the Rekor inclusion proof and the trusted root of the signing era. Offline verification MUST be reported as such and MUST NOT be presented as equivalent to online verification.

## One signature per manifest

A DPP manifest has exactly one `signature` object and one `signed_by` identifier: one manifest, one signer, one package. The `signature` field MUST be an object; an array is invalid.

Several parties are expressed as several manifests linked by `supersedes` (see "Chaining"): each party signs its own manifest over its own bytes, and the chain shows who is responsible for which version. Signing a manifest again replaces its `signature`; it never adds a second one.

# Verification

Verification is a deterministic process. Every check yields one of three outcomes:

-   **pass**: the check was performed and succeeded,
-   **fail**: the check was performed and the evidence is wrong,
-   **unverifiable**: the check could not be performed (for example the signing backend or the predecessor manifest is not available).

The overall result is **failed** if any check fails, **incomplete** if no check fails but at least one is unverifiable, and **verified** if every check passes. An implementation MUST NOT turn **unverifiable** into **pass**, and SHOULD NOT turn it into **fail**. A check the caller did not request (for example chain verification) is not performed and does not affect the result; a verifier SHOULD list it as "not checked". Invalid input is always a **fail** with a report, never a crash.

Steps, in this order:

1.  Parse the manifest JSON. A manifest with duplicate object keys, or violating the input restrictions of "Manifest hash calculation", fails.
2.  Validate the manifest against the JSON schema named by its `schema` field. A manifest that does not validate, or whose `schema` value is unknown to the verifier, fails. The patterns in the schemas are ECMAScript regular expressions that use lookahead; a verifier whose regular-expression engine lacks lookahead MUST implement the same rules in code. The schemas are necessary but not sufficient: 29 February, normalization and byte lengths of paths, uniqueness and case collisions of paths, agreement of `size` with the file, and the `key_id` rules of each backend are checked by the verifier in the steps below.
3.  Rebuild the canonical manifest (without `signature` and `manifest_id`), compute its SHA-256 hash and compare it with `manifest_id`. A verifier MUST recompute and MUST NOT trust the stated value.
4.  Verify `signature` against the canonical manifest byte string, following the rules of its backend. An invalid signature, or a signing key that differs from `key_id`, fails. A backend the verifier does not support, or a signing key that the verifier cannot obtain (no public key or certificate available), is **unverifiable**. When the signature is valid, report the established identity (backend and key identity); see "Key identity and trust".
5.  For each artifact: first vet all paths (see "Artifact paths"), then read each file once, computing the hash with the algorithm named in `artifact.hash` and counting the bytes read. Compare the hash, and compare the count with `size` if present. A missing file fails.
6.  If `supersedes` is non-null and chain verification is requested: verify the previous manifest as described in "Chaining".
7.  If the manifest is a collection manifest (`dpp-collection/1.0`), apply "Collection verification" instead of step 5.

The result lists each check with its outcome.

Verification does NOT require:

-   Network access
-   The original source to be online
-   A signing server or registry
-   Any external service (except optionally for key discovery)

# Chaining

Chaining links manifests through the `supersedes` field, forming a provenance chain:

~~~
M1 (initial delivery)
 ^ supersedes
M2 (updated delivery)
 ^ supersedes
M3 (latest delivery)
~~~

Each manifest references its predecessor by `manifest_id`: the value of `supersedes` is the `manifest_id` of the previous manifest. Tampering with M1 changes M1's `manifest_id`, which no longer matches the value M2 holds in `supersedes`, which in turn breaks M3. This creates a tamper-evident chain rooted in the first manifest.

Each manifest in a chain is signed by its own signer; the signers may differ. The chain shows who is responsible for which version.

Chain verification is optional. A manifest does not contain its predecessor, so the caller must supply it out of band. When chain verification is requested:

1.  Locate the manifest whose recomputed `manifest_id` equals the `supersedes` value. If it is not available, that step is **unverifiable**, not **fail**.
2.  Verify the predecessor with steps 1 to 4 of "Verification". Artifact files of a predecessor are checked only when the corresponding data is supplied.
3.  Continue with the predecessor's own `supersedes`, until it is `null`.

A predecessor MUST be a `dpp/1.0` manifest: collection manifests have no `supersedes` field and cannot be chained. A predecessor that is supplied but is not a valid, correctly signed manifest is a **fail**.

A verifier MUST terminate on a cyclic or unbounded chain, and MUST fail it when it detects a cycle.

A chain proves ancestry, not currency. It does not show that a manifest is the latest one; a recipient who needs that requires an external timestamp or registry.

Chaining is optional. A standalone manifest without `supersedes` is fully valid.

## Use cases for chaining

-   Version history: each IFC model revision links to the previous one
-   Audit trail: each data transformation appends a new manifest
-   Multi-party: each participant signs its own manifest and chains it to the previous one
-   Stream segmentation: time-windowed manifests chain chronologically

# Domain extension model

DPP is domain-independent: the core manifest format has no domain-specific fields. Domains add fields through the `extensions` object.

~~~ json
{
  "schema": "dpp/1.0",
  "domain": "bim-ifc/1.0",
  "extensions": {
    "bim-ifc": {
      "project_id": "KANTOOR-2026-01",
      "ifc_schema": "IFC4",
      "authoring_tool": "ifckit v0.2.1",
      "coordinate_system": "EPSG:7415"
    }
  }
}
~~~

## Extension rules

1.  Extensions are keyed by domain identifier (`bim-ifc`, `gis-geopackage`)
2.  A manifest MAY include multiple extensions from different domains
3.  Extensions are JSON objects, fully defined by the domain
4.  Verification ignores unknown extensions; they don't break validation
5.  Domain-aware verifiers MAY validate extension content

# Client-side collection manifest

The client-side mode collects data from multiple sources and records the provenance of the collection itself.

~~~ json
{
  "schema": "dpp-collection/1.0",
  "manifest_id": "urn:sha256:...",
  "created": "2026-06-23T10:00:00Z",
  "tool": "onderlegger.mauc.nl",
  "session_id": "a1b2c3d4",
  "description": "Perceeldata voor locatie 52.0902,5.1114",
  "sources": [
    {
      "name": "Kadaster",
      "url": "https://api.kadaster.nl/v1/percelen/...",
      "fetch_time": "2026-06-23T10:00:02Z",
      "response_hash": "sha256:d4e5f6a7b8c9...",
      "response_size": 4821033,
      "content_type": "application/geopackage+sqlite3"
    }
  ],
  "signed_by": "onderlegger.mauc.nl",
  "signature": {"backend": "gpg", "key_id": "...", "value": "..."}
}
~~~

## Differences from server-side manifest

| Aspect               | Server-side           | Client-side collection     |
|----------------------|-----------------------|----------------------------|
| Schema               | `dpp/1.0`             | `dpp-collection/1.0`       |
| Signs                | The data provided     | The act of collecting      |
| Artifacts            | `artifacts` array     | `sources` array            |
| Source identity      | Implicit (the signer) | Explicit per source        |
| Network dependency   | None for verification | Sources may be offline     |
| Server-side manifest | Not applicable        | Optional `server_manifest` |

## Combined provenance

When a source provides its own DPP manifest, the collection manifest references it via `server_manifest`. This creates two-layer provenance:

1.  Server layer: Kadaster signs its GeoPackage (server-side)
2.  Client layer: onderlegger signs the collection of Kadaster's data (client-side), referencing Kadaster's manifest

Verification checks both layers. Result: "This data is authentic (Kadaster) and was correctly collected (onderlegger) at this time."

## Collection verification

A collection manifest has no `artifacts`. Steps 1 to 4 of "Verification" apply unchanged. In place of step 5, for each entry of `sources`:

1.  If the caller supplies the response body that was fetched, compute its hash with the algorithm named in `response_hash`, compare it, and check `response_size` if present. A mismatch is a **fail**. The body is matched to the source by `name`, interpreted as a relative path under the artifact path rules. `name` values MUST be unique within a manifest, compared under the same case-folding rule as artifact paths; a duplicate name is a **fail**. A verifier MUST report which supplied body it used for each source. A name that is not a valid relative path cannot be matched by name; that source is **unverifiable** unless the caller identifies the body by other means.
2.  If no body is supplied, the entry is **unverifiable**. The manifest proves that the collector recorded this hash, not that the source ever served it.
3.  If `server_manifest` is present, it is the `manifest_id` of the source's own manifest. When the caller supplies that manifest, verify it as a server-side manifest and check that its recomputed `manifest_id` equals the value. When it is not supplied, the entry is **unverifiable**.

Like a server-side manifest, a collection manifest can carry `extensions` (see "Domain extension model"), for example per-source provenance records of the collection run.

# Discovery

How a verifier finds the manifest for a given dataset:

| Method | Description | Required |
|----|----|----|
| In-band | `manifest.json` next to the data (same directory/zip) | No infrastructure |
| URL | Manifest URL in metadata (HTTP header, API field) | Source online |
| Registry | Hash-based lookup: sha256(file) to manifest | Registry service |
| DNS | DNS TXT record with manifest hash (DNSSEC) | DNSSEC zone |

In-band is the primary method for the protocol: no infrastructure required. Registry and DNS are optional discovery mechanisms.

# Infrastructure components

DPP defines three optional infrastructure components. All are implementable by third parties based on the specification.

## Signing Server

An HTTPS service that signs manifests on behalf of an organization:

-   Holds keys in HSM or secure enclave
-   Authenticates users via OIDC or API key
-   Logs every signing for audit
-   Enforces authorization (who can sign what)

## Manifest Registry

An append-only public registry for manifest publication:

-   Stores manifests by hash
-   Provides timestamp proof (manifest existed at time T)
-   Enables verification without the original sender
-   Analogous to Sigstore Rekor / Certificate Transparency

## Verification Client

The only mandatory component. Implementations:

-   CLI: local verification for CI/CD and automated checks
-   Web: browser-based verification via Web Crypto API

# Conformance

A conforming DPP implementation MUST:

1.  Parse and validate a DPP manifest according to this specification
2.  Compute the canonical hash for verification
3.  Verify signatures for at least one of the normative backends (GPG or PKCS#7), applying the key-identity rules of "Signing"
4.  Verify artifact hashes
5.  Report verification results (pass, fail or unverifiable per check)

A conforming implementation MAY:

1.  Support additional signing backends, including Sigstore (informative)
2.  Validate domain-specific extensions
3.  Handle chaining (supersedes)
4.  Support collection manifests (dpp-collection schema)

# Security considerations

-   Hash algorithm: SHA-256 minimum. SHA-512 recommended for long-term archival (\>10 years).
-   Key compromise: manifests signed before compromise remain verifiable (they contain data hashes). Revoked keys invalidate signatures but not data integrity; the hash still proves the data hasn't changed.
-   Replay and rollback: a valid old manifest with its old data stays valid. `supersedes` links versions, but it does not show that a manifest is the latest; a standalone old manifest verifies on its own. Detecting rollback requires an external timestamp or registry.
-   Path traversal: artifact paths are untrusted input. See "Artifact paths".
-   Canonicalization: {{RFC8785}} (JCS) with the DPP restrictions in "Manifest hash calculation". Any deviation produces a different hash and breaks verification.

# IANA considerations

This document has no IANA actions.

--- back

# Test keys for the examples

The valid manifests in the example directory are signed with throwaway keys made for that purpose. `example-key.pub.asc` is the OpenPGP public key and `example-cert.pem` the X.509 certificate; their private halves were destroyed after signing. They show the file formats and let an implementation verify the examples. They carry no trust and MUST NOT be used for anything else.

# Worked example

This example can be recomputed by hand. The delivery is one file, `hello.txt`, containing the six bytes `"hello\n"`. The manifest below has all required fields; its signature is a placeholder and does not verify.

~~~ json
=============== NOTE: '\\' line wrapping per RFC 8792 ===============

{
  "schema": "dpp/1.0",
  "manifest_id": "urn:sha256:f2e11367c3b94de8d34cabf913159a00a218e15\
\02d9a970de82639432407c535",
  "created": "2026-09-01T10:00:00Z",
  "artifacts": [
    {
      "path": "hello.txt",
      "hash": "sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34\
\d08286a2e846f6be03",
      "size": 6
    }
  ],
  "supersedes": null,
  "signed_by": "Example Org",
  "signature": {
    "backend": "gpg",
    "key_id": "0123456789abcdef0123456789abcdef01234567",
    "value": "c2lnbmF0dXJlLXBsYWNlaG9sZGVy"
  }
}
~~~

Remove `signature` and `manifest_id`, then serialize with JCS. The canonical bytes are one line of UTF-8, shown here without the final newline:

~~~
=============== NOTE: '\\' line wrapping per RFC 8792 ===============

{"artifacts":[{"hash":"sha256:5891b5b522d5df086d0ff0b110fbd9d21bb4fc\
\7163af34d08286a2e846f6be03","path":"hello.txt","size":6}],"created"\
\:"2026-09-01T10:00:00Z","schema":"dpp/1.0","signed_by":"Example Org\
\","supersedes":null}
~~~

The SHA-256 of those bytes gives the `manifest_id` shown above. The file `canonicalization-v1.json`, published next to this specification, contains this manifest as the vector `worked-example-in-spec`, with further vectors for escapes, key order, numbers and nesting. The file `formats-v1.json` lists values that each field format MUST accept or reject. An implementation MUST agree with all of them.

# Comparison with existing protocols

| Protocol | Secures      | Preserves proof | Scope              |
|----------|--------------|-----------------|--------------------|
| TLS      | Connection   | No              | Transport          |
| DNSSEC   | DNS response | No              | DNS                |
| PKCS#7   | Document     | Yes, no context | Documents          |
| in-toto  | Software SCM | Yes             | Software only      |
| C2PA     | Media        | Yes             | Images/audio/video |
| DPP      | Generic data | Yes             | Everything         |
