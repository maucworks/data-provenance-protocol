# Explainer storyboard: "Why DPP" in 30 seconds

Source of truth for the animation on `explainer.html`. Five shots of
six seconds. The captions below are the narration and, together, the
page transcript (also the no-JS / screen-reader alternative).

## Shot 1 — The gap (0–6s)

Visual: left, a pipe with an orange padlock ("TLS: the pipe is
secure"); right, a file with a question mark ("the object: unknown").
Caption: "The internet secures the connection, not the object. A file
you download is just a file — no proof of origin."

## Shot 2 — Produce (6–12s)

Visual: three files (`model.ifc`, `data.csv`, `photo.png`) on the
left; an arrow; a `manifest.json` box on the right listing
`sha256:…` lines. Caption: "The producer lists every file with its
hash in a manifest."

## Shot 3 — Sign (12–18s)

Visual: an orange key stamps a "signature" ribbon onto the manifest.
Caption: "One signature binds the manifest to its maker."

## Shot 4 — Send (18–24s)

Visual: a package labelled "manifest + files" travelling to a
recipient. Caption: "The manifest travels with the data. No platform,
no account, no need to phone home."

## Shot 5 — Verify (24–30s)

Visual: a checklist ticking green, then one row flashing red:
`photo.png — hash mismatch`, stamped FAIL. Caption: "The recipient
rechecks every byte. Changed? It fails — exactly there. Try it below."

## End card

"Verify a delivery yourself — nothing is uploaded." (link to the demo)

## Constraints (must hold for any restyle)

- Same CSP as the demo (`connect-src 'none'`, no inline code).
- `prefers-reduced-motion`: no autoplay; manual stepping only.
- Every visual fact also exists as text on the page.
- Hashes shown are illustrative short prefixes, never presented as
  real digests of the named files.
