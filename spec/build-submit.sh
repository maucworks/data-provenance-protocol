#!/usr/bin/env bash
# Build the Internet-Draft submission artifacts and validate them.
#
# Pipeline: dpp-specification.org -> build-draft.py -> kramdown-rfc (v2 XML)
#   -> xml2rfc --v2v3 (v3 XML, the submission XML) -> xml2rfc --text.
# The v2-to-v3 step exists because kramdown-rfc 1.7.43 emits the deprecated
# v2 vocabulary (<list>, <texttable>, <spanx>, ...); without conversion,
# idnits3 reports 131 warnings (see plans/PLAN-DPP-idnits3-v3.md).
#
# Gates (fail loudly):
#   - perl idnits (2.x) on the .txt: 0 errors, 0 flaws.
#   - node idnits 3.x in submission mode on the v3 .xml: 0 errors,
#     0 warnings except DUPLICATE_DOC_VERSION (which fires if and only if
#     that revision is already posted, i.e. when re-validating -00).
#
# Usage: spec/build-submit.sh [REV]     (default: 00)
# Writes into spec/draft/: -<REV>.md (tracked), -<REV>-v2.xml
# (intermediate), -<REV>.xml (v3 submission), -<REV>.txt (submission).
set -euo pipefail

REV="${1:-00}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DRAFT="$ROOT/spec/draft/draft-dpp-data-provenance-$REV"
MD="$DRAFT.md"
V2="$DRAFT-v2.xml"
XML="$DRAFT.xml"
TXT="$DRAFT.txt"

need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }
need python3; need pandoc; need kramdown-rfc; need idnits
XML2RFC="$(command -v xml2rfc || echo /opt/miniconda3/envs/standard/bin/xml2rfc)"
[ -x "$XML2RFC" ] || { echo "missing tool: xml2rfc" >&2; exit 1; }

# kramdown-rfc fetches RFC references over HTTPS; point Ruby at a real CA
# bundle when the system one is absent (macOS/Homebrew Ruby).
if [ ! -f /etc/ssl/cert.pem ]; then
  CERT="$(python3 -c 'import certifi; print(certifi.where())' 2>/dev/null || true)"
  [ -n "$CERT" ] && export SSL_CERT_FILE="$CERT"
fi

echo "== 1. markdown =="
python3 "$ROOT/spec/build-draft.py" "$REV"

echo "== 2. v2 XML =="
kramdown-rfc "$MD" > "$V2" 2>/dev/null

echo "== 3. v2 -> v3 XML =="
"$XML2RFC" --v2v3 "$V2" -o "$XML" 2>/dev/null

echo "== 4. text =="
( cd "$(dirname "$TXT")" && "$XML2RFC" --text "$(basename "$XML")" 2>/dev/null )
[ -f "$TXT" ] || { echo "no .txt produced" >&2; exit 1; }

echo "== 5. idnits 2.x on .txt =="
if command -v perl-idnits >/dev/null; then IDNITS2=perl-idnits;
elif [ -x /tmp/idnits ]; then IDNITS2="perl /tmp/idnits";
else echo "(skip: perl idnits not found)"; IDNITS2=""; fi
if [ -n "$IDNITS2" ]; then
  SUMMARY="$($IDNITS2 "$TXT" 2>/dev/null | grep 'Summary:' || true)"
  echo "   $SUMMARY"
  case "$SUMMARY" in *"0 errors"*"(**), 0 flaws"*) : ;;
    *) echo "FAIL: idnits 2.x errors/flaws" >&2; exit 1;; esac
fi

echo "== 6. idnits 3.x submission mode on v3 .xml =="
JSON="$(idnits -m submission --no-progress --no-color -o json "$XML")"
python3 - "$JSON" <<'EOF'
import json, sys
nits = json.loads(sys.argv[1])["nits"]
exempt = {"DUPLICATE_DOC_VERSION"}  # fires iff this rev is already posted
bad = [n for n in nits
       if n["severity"] == "ValidationError"
       or (n["severity"] == "ValidationWarning" and n["code"] not in exempt)]
from collections import Counter
print("   ", dict(Counter((n["severity"], n["code"]) for n in nits)) or "clean")
if bad:
    for n in bad:
        print("FAIL:", n["code"], "-", n["desc"][:120])
    sys.exit(1)
EOF

echo "OK: $TXT + $XML idnits-clean"
