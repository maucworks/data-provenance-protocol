#!/usr/bin/env python3
"""Export dpp-specification.org to an Internet-Draft in kramdown-rfc markdown.

The org text is the only source. This script derives the draft; never edit
the output by hand. Title, author and date are read from the org keywords.
Requires ``pandoc``. Turning the markdown into XML or text is a further step
(``kramdown-rfc`` then ``xml2rfc``), not done here.

    python3 spec/build-draft.py
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

SPEC = Path(__file__).resolve().parent
SOURCE = SPEC / "dpp-specification.org"
DOCNAME = "draft-dpp-data-provenance-00"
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


def split_sections(md: str) -> list[tuple[str, str]]:
    parts = re.split(r"^# (.+)$", md, flags=re.M)
    return [(parts[i], parts[i + 1].strip("\n")) for i in range(1, len(parts), 2)]


def refs(numbers: set[int], group: set[int]) -> str:
    return "".join(f"  RFC{n}:\n" for n in sorted(numbers & group))


def main() -> None:
    org = SOURCE.read_text(encoding="utf-8")
    title = keyword(org, "TITLE").split("\u2014")[0].strip()
    author = keyword(org, "AUTHOR")
    date = keyword(org, "DATE").strip("[]")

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
        f"date: {date}\n"
        "category: info\n"
        "ipr: trust200902\n"
        "area: Security\n"
        "keyword: [provenance, integrity, signature, manifest, JSON]\n"
        "stand_alone: yes\n"
        "pi: [toc, sortrefs, symrefs]\n"
        "author:\n"
        f" - name: {author}\n"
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
    text = text.replace("``` example", "```")
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(text, encoding="utf-8")
    print(f"{OUTPUT.relative_to(SPEC.parent)} ({len(text.splitlines())} lines)")


if __name__ == "__main__":
    main()
