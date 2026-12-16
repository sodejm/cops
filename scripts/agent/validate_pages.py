#!/usr/bin/env python3
"""Check links and fragments in the prepared COPS documentation site without network access."""

from __future__ import annotations

import argparse
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

# Mirror docs/_config.yml. Links leaving this Pages project must use an external host.
HOST = "sodejm.github.io"
PREFIX = "/cops/"


class Document(HTMLParser):
    """Collect link destinations and anchors from one rendered HTML file."""

    def __init__(self, page: Path) -> None:
        super().__init__()
        self.targets: list[str] = []
        self.anchors: set[str] = set()
        self.feed(page.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Accept HTML ids and legacy named anchors, including character references."""
        for name, value in attrs:
            if not value:
                continue
            if name in {"href", "src"}:
                self.targets.append(value)
            elif name == "id" or (tag == "a" and name == "name"):
                self.anchors.add(value)


def validate(site: Path) -> int:
    """Resolve every local target at its published URL, including directory aliases."""
    if not (site / "index.html").is_file():
        print("Pages build missing index.html", file=sys.stderr)
        return 1

    files = {p.relative_to(site).as_posix(): p for p in sorted(site.rglob("*")) if p.is_file()}
    pages = {name: Document(path) for name, path in files.items() if name.endswith(".html")}
    checked = 0
    errors = 0
    for name, page in pages.items():
        base = f"https://{HOST}{PREFIX}{quote(name)}"
        for target in page.targets:
            try:
                url = urlsplit(urljoin(base, target))
                if url.scheme not in {"https", "http"} or url.hostname != HOST:
                    continue
            except ValueError:
                print(f"{name}: invalid URL {target}", file=sys.stderr)
                errors += 1
                continue
            checked += 1
            # Resolve by inventory membership. Never open a path supplied by a link.
            path = unquote(url.path)
            # The Pages server adds a trailing slash for a directory URL.
            if path == PREFIX.rstrip("/"):
                path = PREFIX
            key = path.removeprefix(PREFIX)
            if key.endswith("/") or not key:
                key += "index.html"
            elif key not in files and f"{key}/index.html" in files:
                key += "/index.html"
            if not path.startswith(PREFIX) or ".." in key.split("/"):
                problem = "outside site"
            elif key not in files:
                problem = "missing file"
            elif key in pages and url.fragment and unquote(url.fragment) not in pages[key].anchors:
                problem = "missing anchor"
            else:
                continue
            print(f"{name}: {problem} {target}", file=sys.stderr)
            errors += 1
    print(f"Checked {len(pages)} HTML files and {checked} local links, found {errors} errors.")
    return int(errors > 0)


def main() -> int:
    """Read a prepared Jekyll site and return a nonzero exit code on broken navigation."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--site", type=Path, default=Path("_site"), help="Prepared site directory")
    return validate(parser.parse_args().site)


if __name__ == "__main__":
    raise SystemExit(main())
