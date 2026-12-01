#!/usr/bin/env python3
# SPDX-License-Identifier: CC0-1.0
"""Build requirements.json from the normative paragraphs of the specification.

The specification source (dpp-specification.org) stays the only source. This
script extracts every paragraph that contains an RFC 2119 keyword and gives it
a content-derived id, so an agent or a conformance matrix can refer to a
statement without a second hand-maintained list.

Usage:
    python build-requirements.py           # write requirements.json
    python build-requirements.py --check   # fail if requirements.json is stale
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "dpp-specification.org"
OUTPUT = HERE / "requirements.json"

KEYWORDS = (
    "MUST NOT",
    "MUST",
    "SHALL NOT",
    "SHALL",
    "SHOULD NOT",
    "SHOULD",
    "MAY",
    "REQUIRED",
    "NOT RECOMMENDED",
)
KEYWORD_RE = re.compile(
    r"\b(" + "|".join(re.escape(word) for word in sorted(KEYWORDS, key=len, reverse=True)) + r")\b"
)

HEADING_RE = re.compile(r"^(\*+)\s+(.*)$")
BLOCK_BEGIN_RE = re.compile(r"^#\+begin_", re.IGNORECASE)
BLOCK_END_RE = re.compile(r"^#\+end_", re.IGNORECASE)
LIST_OR_TABLE_RE = re.compile(r"^(?:[-+]\s|\d+[.)]\s|\|)")


class Paragraph:
    __slots__ = ("section", "line", "lines")

    def __init__(self, section: str, line: int, lines: list[str]) -> None:
        self.section = section
        self.line = line
        self.lines = lines


def iter_paragraphs(text: str):
    """Yield Paragraph objects in document order, skipping code and drawers."""
    headings: list[tuple[int, str]] = []
    in_block = False
    in_drawer = False
    lines: list[str] = []
    first_line = 0

    def section() -> str:
        return " > ".join(title for _, title in headings)

    def take() -> Paragraph | None:
        nonlocal lines, first_line
        if not lines:
            return None
        paragraph = Paragraph(section(), first_line, lines)
        lines = []
        first_line = 0
        return paragraph

    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if in_block:
            if BLOCK_END_RE.match(line):
                in_block = False
            continue
        if in_drawer:
            if line.strip().upper() == ":END:":
                in_drawer = False
            continue
        if BLOCK_BEGIN_RE.match(line):
            paragraph = take()
            if paragraph is not None:
                yield paragraph
            in_block = True
            continue
        if line.strip().upper() == ":PROPERTIES:":
            paragraph = take()
            if paragraph is not None:
                yield paragraph
            in_drawer = True
            continue
        heading = HEADING_RE.match(line)
        if heading is not None:
            paragraph = take()
            if paragraph is not None:
                yield paragraph
            level = len(heading.group(1))
            title = heading.group(2).strip()
            headings = [entry for entry in headings if entry[0] < level]
            headings.append((level, title))
            continue
        if not line.strip():
            paragraph = take()
            if paragraph is not None:
                yield paragraph
            continue
        if line.startswith("#"):
            continue
        if not lines:
            first_line = number
        lines.append(line.strip())

    paragraph = take()
    if paragraph is not None:
        yield paragraph


def is_list_paragraph(paragraph: Paragraph) -> bool:
    return bool(paragraph.lines) and bool(LIST_OR_TABLE_RE.match(paragraph.lines[0]))


def merge_intro_with_list(paragraphs: list[Paragraph]) -> list[Paragraph]:
    """Join "A manifest MUST NOT contain:" with the list that follows it."""
    merged: list[Paragraph] = []
    for paragraph in paragraphs:
        previous = merged[-1] if merged else None
        if (
            previous is not None
            and previous.lines[-1].endswith(":")
            and is_list_paragraph(paragraph)
            and paragraph.section == previous.section
        ):
            previous.lines.extend(paragraph.lines)
        else:
            merged.append(paragraph)
    return merged


def requirement_id(section: str, text: str) -> str:
    digest = hashlib.sha256(f"{section}\n{text}".encode("utf-8")).hexdigest()
    return f"R-{digest[:12]}"


def is_normative(section: str) -> bool:
    """Appendices and sections marked informative do not state requirements."""
    headings = section.split(" > ")
    if headings[0] == "Appendices":
        return False
    return not any("informative" in heading.lower() for heading in headings)


def build() -> dict[str, object]:
    paragraphs = merge_intro_with_list(list(iter_paragraphs(SOURCE.read_text(encoding="utf-8"))))
    requirements = []
    for paragraph in paragraphs:
        if paragraph.section.split(" > ")[-1] == "Requirements language":
            # The definition of the keywords is not itself a requirement.
            continue
        text = " ".join(" ".join(paragraph.lines).split())
        keywords = KEYWORD_RE.findall(text)
        if not keywords:
            continue
        seen: list[str] = []
        for keyword in keywords:
            if keyword not in seen:
                seen.append(keyword)
        requirements.append(
            {
                "id": requirement_id(paragraph.section, text),
                "section": paragraph.section,
                "line": paragraph.line,
                "normative": is_normative(paragraph.section),
                "keywords": seen,
                "text": text,
            }
        )

    return {
        "$id": "https://maucworks.github.io/data-provenance-protocol/spec/requirements.json",
        "title": "Normative statements in the DPP specification",
        "description": (
            "Generated from dpp-specification.org by build-requirements.py. Each entry is a "
            "paragraph or list that contains an RFC 2119 keyword. The id is derived from the "
            "section path and the text, so it changes only when the statement changes. The "
            "specification text remains the normative source; this file is an index."
        ),
        "source": "dpp-specification.org",
        "keywords": list(KEYWORDS),
        "count": len(requirements),
        "requirements": requirements,
    }


def render(document: dict[str, object]) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if requirements.json differs from the generated output",
    )
    args = parser.parse_args()

    if not SOURCE.is_file():
        print(f"error: {SOURCE} not found", file=sys.stderr)
        return 2

    output = render(build())
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else ""
        if current != output:
            print("requirements.json is stale: run build-requirements.py", file=sys.stderr)
            return 1
        print("requirements.json is current")
        return 0

    OUTPUT.write_text(output, encoding="utf-8")
    print(f"{OUTPUT.name}: {build()['count']} requirements")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
