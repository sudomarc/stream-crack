#!/usr/bin/env python3
"""Validate the static StreamCrack website before publishing GitHub Pages."""

from __future__ import annotations

import json
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "docs"
PAGES_PREFIX = "/stream-crack/"
ERRORS: list[str] = []


class PageParser(HTMLParser):
    def __init__(self, page: Path) -> None:
        super().__init__(convert_charrefs=True)
        self.page = page
        self.ids: set[str] = set()
        self.fragments: list[str] = []
        self.local_paths: list[str] = []
        self.external_blank_links: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        element_id = attributes.get("id")
        if element_id:
            if element_id in self.ids:
                ERRORS.append(f"{self.page.relative_to(ROOT)}: duplicate id '{element_id}'")
            self.ids.add(element_id)

        for attribute in ("href", "src"):
            value = attributes.get(attribute)
            if not value:
                continue
            parsed = urlsplit(value)
            if parsed.scheme or parsed.netloc or value.startswith("data:"):
                if attribute == "href" and attributes.get("target") == "_blank":
                    rel = set((attributes.get("rel") or "").lower().split())
                    if "noopener" not in rel:
                        ERRORS.append(
                            f"{self.page.relative_to(ROOT)}: external target=_blank link "
                            f"does not include rel=noopener: {value}"
                        )
                continue
            if value.startswith("#"):
                if attribute == "href":
                    self.fragments.append(parsed.fragment)
                continue
            if value.startswith(PAGES_PREFIX):
                self.local_paths.append(value)
            elif not value.startswith("//"):
                self.local_paths.append(value)

    def error(self, message: str) -> None:
        ERRORS.append(f"{self.page.relative_to(ROOT)}: {message}")


def resolve_local(page: Path, value: str) -> Path | None:
    parsed = urlsplit(value)
    path = parsed.path
    if not path:
        return page

    if path.startswith(PAGES_PREFIX):
        relative = path[len(PAGES_PREFIX):]
        candidate = SITE / relative
    elif path.startswith("/"):
        return None
    else:
        candidate = page.parent / path

    candidate = candidate.resolve()
    try:
        candidate.relative_to(SITE.resolve())
    except ValueError:
        ERRORS.append(f"{page.relative_to(ROOT)}: local path escapes docs/: {value}")
        return None

    if candidate.is_dir() or str(candidate).endswith("/"):
        candidate = candidate / "index.html"
    elif not candidate.suffix:
        candidate = candidate / "index.html"

    return candidate


def main() -> int:
    if not SITE.is_dir():
        ERRORS.append("docs/ directory is missing")
        return fail()

    pages = sorted(SITE.glob("*.html"))
    if not pages:
        ERRORS.append("no HTML pages found in docs/")
        return fail()

    for page in pages:
        parser = PageParser(page)
        try:
            parser.feed(page.read_text(encoding="utf-8"))
            parser.close()
        except (OSError, UnicodeError) as exc:
            ERRORS.append(f"{page.relative_to(ROOT)}: could not read page: {exc}")
            continue

        for fragment in parser.fragments:
            if fragment not in parser.ids:
                ERRORS.append(
                    f"{page.relative_to(ROOT)}: fragment '#{fragment}' has no matching id"
                )

        for value in parser.local_paths:
            target = resolve_local(page, value)
            if target is not None and not target.is_file():
                ERRORS.append(
                    f"{page.relative_to(ROOT)}: local reference does not exist: {value}"
                )

    index = SITE / "index.html"
    if index.is_file():
        index_text = index.read_text(encoding="utf-8")
        if "@@STREAMCRACK_VERSION@@" not in index_text:
            ERRORS.append("docs/index.html: version placeholder is missing")
        for required in (
            "assets/css/style.css",
            "assets/js/site.js",
            "assets/images/logo.svg",
            "manifest.webmanifest",
        ):
            if not (SITE / required).is_file():
                ERRORS.append(f"required website asset is missing: docs/{required}")

        stylesheet = SITE / "assets/css/style.css"
        if stylesheet.is_file():
            css = stylesheet.read_text(encoding="utf-8")
            if css.count("{") != css.count("}"):
                ERRORS.append("docs/assets/css/style.css: unbalanced CSS braces")

    manifest = SITE / "manifest.webmanifest"
    if manifest.is_file():
        try:
            json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            ERRORS.append(f"docs/manifest.webmanifest: invalid JSON: {exc}")

    sitemap = SITE / "sitemap.xml"
    if sitemap.is_file():
        try:
            ET.parse(sitemap)
        except (OSError, ET.ParseError) as exc:
            ERRORS.append(f"docs/sitemap.xml: invalid XML: {exc}")

    robots = SITE / "robots.txt"
    if robots.is_file() and "sitemap.xml" not in robots.read_text(encoding="utf-8"):
        ERRORS.append("docs/robots.txt: sitemap declaration is missing")

    if ERRORS:
        return fail()

    print(
        f"Website validation passed: {len(pages)} HTML pages, "
        "local references, assets, manifest, and sitemap."
    )
    return 0


def fail() -> int:
    for error in ERRORS:
        print(f"::error::{error}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
