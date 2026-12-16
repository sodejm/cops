#!/usr/bin/env python3
"""Post-process Jekyll generated site to ensure clean index structure and link integrity.

Rules:
1. Purge any raw .md files in the build output directory (_site/).
   GitHub Pages serves *.md files as 'Content-Type: text/markdown'. If a redirect
   or HTML page is saved with a .md extension, browsers will display raw HTML tags
   as plain text rather than parsing and executing them. By removing *.md files,
   any request ending in .md triggers GitHub Pages' 404 handler (404.html), which
   is served as 'Content-Type: text/html' and executes an instant client-side redirect.
2. Rewrite in-site Markdown links to HTML. Link to tracked repository files and
   directories outside docs/ on GitHub at the documentation checkout's commit.
3. For every HTML page (e.g. getting-started.html), create a clean directory index
   (e.g. getting-started/index.html) so requests with or without trailing slashes
   resolve cleanly. Adjust relative links and resources for that extra directory.
"""

from __future__ import annotations

import argparse
import posixpath
import re
import subprocess
import sys
from html import unescape
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
REPOSITORY_URL = "https://github.com/sodejm/cops"
HREF = re.compile(r"""(?P<attribute>(?<![\w:-])href\s*=\s*)(?P<quote>["'])(?P<url>.*?)(?P=quote)""", re.IGNORECASE)
ALIAS_URL = re.compile(
    r"""(?P<attribute>(?<![\w:-])(?:href|src)\s*=\s*)(?P<quote>["'])(?P<url>.*?)(?P=quote)""", re.IGNORECASE
)


def _read_source_tree() -> tuple[str, dict[str, str]]:
    """Read link targets from the build's source commit, including directory entries."""
    revision = subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=REPOSITORY_ROOT, stderr=subprocess.PIPE, text=True
    ).strip()
    entries = subprocess.check_output(
        ["git", "ls-tree", "-rtz", "--full-tree", revision], cwd=REPOSITORY_ROOT, stderr=subprocess.PIPE
    )
    targets = {".": "tree"}
    for entry in entries.split(b"\0"):
        if entry:
            metadata, path = entry.split(b"\t", 1)
            kind = metadata.split()[1].decode("ascii")
            if kind in {"blob", "tree"}:
                targets[path.decode("utf-8", errors="surrogateescape")] = kind
    return revision, targets


def _rewrite_href(href: str, page_dir: str, revision: str, targets: dict[str, str]) -> str:
    """Resolve local links from the source page's directory under docs/."""
    path = re.split(r"[?#]", href, maxsplit=1)[0]
    suffix = href[len(path) :]
    try:
        destination = urlsplit(unescape(href))
    except ValueError:
        return href
    if not path or destination.scheme or destination.netloc or path.startswith("//"):
        return href
    if path.startswith("/"):
        return f"{path[:-3]}.html{suffix}" if path.endswith(".md") else href

    decoded_path = unquote(unescape(path), errors="surrogateescape")
    if decoded_path.startswith("/") or "\\" in decoded_path:
        return href
    site_target = posixpath.normpath(posixpath.join(page_dir, decoded_path))
    if site_target == ".." or site_target.startswith("../"):
        repo_target = posixpath.normpath(posixpath.join("docs", site_target))
        if repo_target == "docs" or repo_target.startswith("docs/"):
            # A relative source link can leave docs/ and re-enter through the repository root.
            target_from_docs = posixpath.relpath(repo_target, "docs")
            path = quote(posixpath.relpath(target_from_docs, page_dir), errors="surrogateescape")
            if decoded_path.endswith("/") or repo_target == "docs":
                path += "/"
        else:
            kind = targets.get(repo_target)
            if kind is None:
                return href
            source_path = "" if repo_target == "." else f"/{quote(repo_target, errors='surrogateescape')}"
            if kind == "tree" and path.endswith("/"):
                source_path += "/"
            return f"{REPOSITORY_URL}/{kind}/{revision}{source_path}{suffix}"

    return f"{path[:-3]}.html{suffix}" if path.endswith(".md") else f"{path}{suffix}"


def _rebase_alias_url(match: re.Match[str]) -> str:
    """Keep a relative href or src pointed at the same target from a directory alias."""
    url = match["url"]
    try:
        destination = urlsplit(unescape(url))
    except ValueError:
        return match[0]
    if destination.scheme or destination.netloc or not destination.path or destination.path.startswith(("/", "\\")):
        return match[0]
    link = url.lstrip()
    spacing = url[: len(url) - len(link)]
    return f"{match['attribute']}{match['quote']}{spacing}../{link}{match['quote']}"


def process_site(site_dir: Path) -> int:
    if not site_dir.is_dir():
        print(f"Error: site directory does not exist: {site_dir}", file=sys.stderr)
        return 1

    try:
        revision, targets = _read_source_tree()
    except OSError, subprocess.CalledProcessError:
        print("Error: cannot read the Git commit and tree for the Pages source checkout", file=sys.stderr)
        return 1

    # 1. Purge any raw .md files so GitHub Pages will not serve them as text/markdown.
    removed_md = 0
    for md_path in list(site_dir.rglob("*.md")):
        try:
            md_path.unlink()
            removed_md += 1
        except Exception as err:
            print(f"Warning: could not delete {md_path}: {err}", file=sys.stderr)

    html_files = list(site_dir.rglob("*.html"))
    created_indexes = 0

    # 2. Rewrite in-site Markdown links and link out to sources outside the site.
    for html_path in html_files:
        try:
            content = html_path.read_text(encoding="utf-8")
            page_dir = html_path.parent.relative_to(site_dir).as_posix()
            rewritten = HREF.sub(
                lambda match, page_dir=page_dir: (
                    f"{match['attribute']}{match['quote']}"
                    f"{_rewrite_href(match['url'], page_dir, revision, targets)}{match['quote']}"
                ),
                content,
            )
            if rewritten != content:
                html_path.write_text(rewritten, encoding="utf-8")
        except Exception as err:
            print(f"Warning: could not rewrite links in {html_path}: {err}", file=sys.stderr)

    # 3. For every HTML file (e.g., getting-started.html), ensure directory index exists
    for html_path in list(site_dir.rglob("*.html")):
        if html_path.name in ("index.html", "404.html"):
            continue

        stem = html_path.stem
        dir_index = html_path.parent / stem / "index.html"
        if not dir_index.exists():
            try:
                dir_index.parent.mkdir(parents=True, exist_ok=True)
                # Copy the full HTML content so direct directory hits render without redirect hops
                content = html_path.read_text(encoding="utf-8")
                dir_index.write_text(ALIAS_URL.sub(_rebase_alias_url, content), encoding="utf-8")
                created_indexes += 1
            except Exception as err:
                print(f"Warning: could not create {dir_index}: {err}", file=sys.stderr)

    print(
        f"Pages post-processing complete: removed {removed_md} .md file(s), created {created_indexes} directory index(es)."
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--site",
        type=Path,
        default=Path("_site"),
        help="Path to generated site directory",
    )
    args = parser.parse_args()
    return process_site(args.site)


if __name__ == "__main__":
    raise SystemExit(main())
