"""Exercise the offline check for reader navigation in a built Pages site."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "agent" / "validate_pages.py"


def _check(site: Path) -> subprocess.CompletedProcess[str]:
    """Run the documented command outside the source checkout."""
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--site", str(site)], cwd=site, capture_output=True, text=True, check=False
    )


def test_published_links_resolve_from_each_document(tmp_path: Path) -> None:
    """Follow root, page, asset, encoded and same-document links. Never fetch external sites."""
    guide = tmp_path / "guide"
    guide.mkdir()
    (tmp_path / "index.html").write_text(
        '<a href="guide/?view=all&amp;sort=a#two%20words">Read</a>'
        '<a href="https://sodejm.github.io/cops/guide/index.html#part">Guide</a>'
        '<a href="/cops/guide#part">Short directory URL</a><a href="/cops">Root</a>'
        '<a href="https://example.invalid/missing#ignored">External</a><a href="mailto:a@example.org">Email</a>'
    )
    (tmp_path / "a b.css").write_text("/* styles */")
    (guide / "index.html").write_text(
        '<a href="/cops/">Home</a><a id="two words" href="#part">Part</a>'
        '<a name="part" href="../a%20b.css?v=1">CSS</a><img src="/cops/a%20b.css">'
    )
    result = _check(tmp_path)
    assert result.returncode == 0, result.stderr
    assert "2 HTML files" in result.stdout
    assert "8 local links" in result.stdout


def test_report_missing_heading_and_misplaced_copy(tmp_path: Path) -> None:
    """Catch stale sidebar fragments and targets absent from the generated directory copy."""
    (tmp_path / "index.html").write_text('<h1 id="1-overview">Overview</h1><a href="/cops/#overview">Start</a>')
    (tmp_path / "topic.html").write_text("Topic")
    alias = tmp_path / "guide"
    alias.mkdir()
    (alias / "index.html").write_text(
        '<a href="topic.html?q=1#first">Topic</a><a href="../../specs/example.html">Spec</a>'
        '<img src="/cops/missing.svg">'
    )
    result = _check(tmp_path)
    assert result.returncode == 1
    assert "index.html: missing anchor /cops/#overview" in result.stderr
    assert "guide/index.html: missing file topic.html?q=1#first" in result.stderr
    assert "guide/index.html: outside site ../../specs/example.html" in result.stderr
    assert "guide/index.html: missing file /cops/missing.svg" in result.stderr


def test_empty_build_cannot_pass(tmp_path: Path) -> None:
    """A missing or empty build must not produce a successful release check."""
    result = _check(tmp_path)
    assert result.returncode == 1
    assert "missing index.html" in result.stderr


def test_report_invalid_and_escaped_urls(tmp_path: Path) -> None:
    """An invalid host or encoded traversal cannot resolve to a local document."""
    (tmp_path / "index.html").write_text('<a href="https://[invalid">Broken</a><a href="%2e%2e/index.html">Parent</a>')
    result = _check(tmp_path)
    assert result.returncode == 1
    assert "index.html: invalid URL https://[invalid" in result.stderr
    assert "index.html: outside site %2e%2e/index.html" in result.stderr
