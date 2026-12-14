#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Export dpp-specification.org to an Internet-Draft in kramdown-rfc markdown.

The org text is the only source. This script derives the draft; never edit
the output by hand. Title, author and date are read from the org keywords.
Requires ``pandoc``. Long lines in code blocks are folded as in RFC 8792
(the org source stays unfolded and exact).

Turning the markdown into XML and text needs ``kramdown-rfc`` and ``xml2rfc``.
The full submission pipeline (v2 to v3 conversion plus both idnits gates)
lives in ``spec/build-submit.sh``; run that instead of the steps below:

    spec/build-submit.sh [REV]      # default REV is 00

Manual steps (what build-submit.sh automates):

    python3 spec/build-draft.py [REV]
    kramdown-rfc spec/draft/draft-dpp-data-provenance-<REV>.md > v2.xml
    xml2rfc --v2v3 v2.xml -o draft-dpp-data-provenance-<REV>.xml
    xml2rfc --text draft-dpp-data-provenance-<REV>.xml

``kramdown-rfc`` downloads the RFC reference entries, so it needs network
access and a readable OpenSSL certificate file. On Void Linux, Ruby looks for
``/etc/ssl/cert.pem`` while the system provides ``/etc/ssl/certs.pem``; a
symlink fixes that (``sudo ln -s /etc/ssl/certs/ca-certificates.crt
/etc/ssl/cert.pem``). The gem executables live in
``/usr/lib/ruby/gems/3.4.0/bin``, which must be on ``PATH``.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

SPEC = Path(__file__).resolve().parent
SOURCE = SPEC / "dpp-specification.org"
# Optional argv[1] overrides the revision: `build-draft.py 01` writes
# draft-dpp-data-provenance-01.md. Default stays -00 (the published draft).
DOCNAME = (
    f"draft-dpp-data-provenance-{sys.argv[1]}"
    if len(sys.argv) > 1
    else "draft-dpp-data-provenance-00"
)
OUTPUT = SPEC / "draft" / f"{DOCNAME}.md"

NORMATIVE = {2119, 8174, 8785, 3339, 8259, 6234, 9580, 5652, 7493, 4648}
INFORMATIVE: set[int] = set()


def keyword(text: str, name: str) -> str:
    m = re.search(rf"^#\+{name}:\s*(.+)$", text, re.M)
    if not m:
        sys.exit(f"missing #+{name}: in {SOURCE.name}")
    return m.group(1).strip()


def pandoc(path: Path) -> str:
    cmd = [
        "pandoc", "-f", "org-smart",
        "-t", "markdown-smart-header_attributes-inline_code_attributes-simple_tables-multiline_tables-grid_tables",
        "--wrap=none", "--markdown-headings=atx", str(path),
    ]
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def cite(body: str) -> tuple[str, set[int]]:
    body = body.replace(
        "BCP 14, RFC 2119 and RFC 8174", "BCP 14 {{RFC2119}} {{RFC8174}}"
    )
    cited: set[int] = set()

    def sub(m: re.Match[str]) -> str:
        number = int(m.group(1))
        cited.add(number)
        return f"{{{{RFC{number}}}}}"

    body = re.sub(r"(?<!\{\{)\bRFC (\d{3,5})\b", sub, body)
    cited.update(int(n) for n in re.findall(r"\{\{RFC(\d+)\}\}", body))
    return body, cited


FOLD_WIDTH = 69
FOLD_HEADER = "=============== NOTE: '\\\\' line wrapping per RFC 8792 ==============="


def fold_line(line: str, width: int = FOLD_WIDTH) -> list[str]:
    """Fold one line with the RFC 8792 'double backslash' strategy.

    A folded line ends in ``\\``; the next one starts with ``\\``. Unfolding
    removes the sequence backslash, newline, backslash.
    """
    if len(line) <= width:
        return [line]
    out = [line[: width - 1] + "\\"]
    rest = line[width - 1 :]
    while rest:
        if len(rest) <= width - 1:
            out.append("\\" + rest)
            break
        out.append("\\" + rest[: width - 2] + "\\")
        rest = rest[width - 2 :]
    return out


def fold_code_blocks(md: str) -> str:
    """Fold fenced code blocks that contain lines longer than the width."""
    # kramdown-rfc fails on backtick fences that contain a blank line, which
    # the RFC 8792 header requires; tilde fences work everywhere.
    lines, out, block = md.split("\n"), [], None
    for line in lines:
        if re.match(r"^\s*(```|~~~)", line):
            line = re.sub(r"^(\s*)`{3,}", r"\1~~~", line)
            if block is None:
                block = [line]
            else:
                body = block[1:]
                if any(len(b) > FOLD_WIDTH for b in body):
                    block = [block[0], FOLD_HEADER, ""] + [
                        piece for b in body for piece in fold_line(b)
                    ]
                out.extend(block + [line])
                block = None
        elif block is not None:
            block.append(line)
        else:
            out.append(line)
    return "\n".join(out)


def split_sections(md: str) -> list[tuple[str, str]]:
    parts = re.split(r"^# (.+)$", md, flags=re.M)
    return [(parts[i], parts[i + 1].strip("\n")) for i in range(1, len(parts), 2)]


def refs(numbers: set[int], group: set[int]) -> str:
    return "".join(f"  RFC{n}:\n" for n in sorted(numbers & group))


def main() -> None:
    org = SOURCE.read_text(encoding="utf-8")
    title = keyword(org, "TITLE").split(":")[0].strip()
    author = keyword(org, "AUTHOR")
    ins = keyword(org, "AUTHOR_INS")
    author_org = keyword(org, "AUTHOR_ORG")
    email = keyword(org, "AUTHOR_EMAIL")
    street = keyword(org, "AUTHOR_STREET")
    city = keyword(org, "AUTHOR_CITY")
    code = keyword(org, "AUTHOR_CODE")
    country = keyword(org, "AUTHOR_COUNTRY")

    sections = split_sections(pandoc(SOURCE))
    abstract = next(body for name, body in sections if name == "Abstract")
    middle = [(n, b) for n, b in sections if n not in ("Abstract", "Appendices")]
    appendices = next(b for n, b in sections if n == "Appendices")

    def render(name: str, body: str) -> str:
        return f"# {name}\n\n{body}\n"

    main_text = "\n".join(render(n, b) for n, b in middle)
    back_text = re.sub(r"^## ", "# ", appendices, flags=re.M)

    abstract, c1 = cite(abstract)
    main_text, c2 = cite(main_text)
    back_text, c3 = cite(back_text)
    cited = c1 | c2 | c3

    front = (
        "---\n"
        f"title: {title}\n"
        "abbrev: DPP\n"
        f"docname: {DOCNAME}\n"
        "submissiontype: IETF\n"
        "category: info\n"
        "ipr: trust200902\n"
        "area: Security\n"
        "keyword: [provenance, integrity, signature, manifest, JSON]\n"
        "stand_alone: yes\n"
        "pi: [toc, sortrefs, symrefs]\n"
        "author:\n"
        f" - ins: {ins}\n"
        f"   name: {author}\n"
        f"   org: {author_org}\n"
        f"   street: {street}\n"
        f"   city: {city}\n"
        f"   code: {code}\n"
        f"   country: {country}\n"
        f"   email: {email}\n"
        "normative:\n"
        f"{refs(cited, NORMATIVE)}"
        f"{'informative:' + chr(10) + refs(cited, INFORMATIVE) if cited & INFORMATIVE else ''}"
        "---\n\n"
        f"<!-- Generated from {SOURCE.name} by build-draft.py. Do not edit. -->\n\n"
    )
    text = (
        front
        + f"--- abstract\n\n{abstract}\n\n"
        + f"--- middle\n\n{main_text}\n"
        + f"--- back\n\n{back_text}\n"
    )
    text = fold_code_blocks(text.replace("``` example", "```"))
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"{OUTPUT.relative_to(SPEC.parent)} ({len(text.splitlines())} lines)")


if __name__ == "__main__":
    main()
