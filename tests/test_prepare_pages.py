"""Tests for Jekyll site post-processing script (prepare_pages.py)."""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "agent" / "prepare_pages.py"

spec = importlib.util.spec_from_file_location("prepare_pages", SCRIPT_PATH)
prepare_pages = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare_pages)


def test_prepare_pages_purges_md_and_creates_clean_indexes(tmp_path: Path):
    """Verify prepare_pages purges .md files, rewrites links, and copies directory indexes."""
    # Setup simulated Jekyll output
    home_html = tmp_path / "index.html"
    home_html.write_text(
        '<html><body><a href="getting-started.md">Getting Started</a>'
        '<a href="sub/deep.md#section">Deep Link</a>'
        '<a href="https://example.com/external.md">External</a></body></html>',
        encoding="utf-8",
    )

    getting_started_html = tmp_path / "getting-started.html"
    getting_started_html.write_text(
        "<html><head><title>Getting Started</title></head><body><h1>Content</h1></body></html>",
        encoding="utf-8",
    )

    stray_md = tmp_path / "getting-started.md"
    stray_md.write_text("Stray markdown that should be purged", encoding="utf-8")

    not_found_html = tmp_path / "404.html"
    not_found_html.write_text("<html><body>404</body></html>", encoding="utf-8")

    assert stray_md.exists()

    result = prepare_pages.process_site(tmp_path)
    assert result == 0

    # 1. Verify stray .md file was purged
    assert not stray_md.exists()
    assert list(tmp_path.rglob("*.md")) == []

    # 2. Verify links in index.html were rewritten to .html (and external links untouched)
    updated_home = home_html.read_text(encoding="utf-8")
    assert 'href="getting-started.html"' in updated_home
    assert 'href="sub/deep.html#section"' in updated_home
    assert 'href="https://example.com/external.md"' in updated_home

    # 3. Verify directory index was created with matching content
    dir_index = tmp_path / "getting-started" / "index.html"
    assert dir_index.is_file()
    assert dir_index.read_text(encoding="utf-8") == getting_started_html.read_text(encoding="utf-8")

    # 4. Verify 404.html did not create 404/index.html
    assert not (tmp_path / "404" / "index.html").exists()


def test_pages_home_links_to_committed_specifications(tmp_path: Path):
    """Exercise the published homepage's repository-relative specification links."""
    source = (ROOT / "docs" / "index.md").read_text(encoding="utf-8")
    spec_links = re.findall(r"\]\(\.\./(specs/[^)]+\.md)\)", source)
    assert len(spec_links) >= 5
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    home = tmp_path / "index.html"
    home.write_text("\n".join(f'<a href="../{link}">Specification</a>' for link in spec_links), encoding="utf-8")

    subprocess.run([sys.executable, str(SCRIPT_PATH), "--site", str(tmp_path)], cwd=tmp_path, check=True)

    result = home.read_text(encoding="utf-8")
    for link in spec_links:
        subprocess.run(["git", "cat-file", "-e", f"{revision}:{link}"], cwd=ROOT, check=True)
        assert f'href="https://github.com/sodejm/cops/blob/{revision}/{link}"' in result


def test_pages_distinguishes_site_links_from_revision_bound_repository_links(tmp_path: Path, monkeypatch):
    """Resolve nested files and directories against the committed tree and retain URL suffixes."""
    repo = tmp_path / "repo"
    repo.mkdir()
    source_dir = repo / "specs" / "reference"
    source_dir.mkdir(parents=True)
    (source_dir / "guide & notes.md").write_text("committed", encoding="utf-8")
    (source_dir / "schema.json").write_text("{}", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "add", "specs"], cwd=repo, check=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            f"core.hooksPath={repo / '.git/hooks'}",
            "commit",
            "-qm",
            "fixture",
        ],
        cwd=repo,
        check=True,
    )
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    (source_dir / "guide & notes.md").unlink()
    (source_dir / "staged.md").write_text("only staged", encoding="utf-8")
    subprocess.run(["git", "add", "specs/reference/staged.md"], cwd=repo, check=True)
    monkeypatch.setattr(prepare_pages, "REPOSITORY_ROOT", repo)

    site = tmp_path / "site"
    page = site / "section" / "deep" / "page.html"
    page.parent.mkdir(parents=True)
    relative_links = {
        "../../../specs/reference/guide%20%26%20notes.md?mode=plain&amp;x=2#example": (
            f"https://github.com/sodejm/cops/blob/{revision}/specs/reference/guide%20%26%20notes.md"
            "?mode=plain&amp;x=2#example"
        ),
        "../../../specs/reference/?tab=readme#intro": (
            f"https://github.com/sodejm/cops/tree/{revision}/specs/reference/?tab=readme#intro"
        ),
        "../../../specs/reference/schema.json": f"https://github.com/sodejm/cops/blob/{revision}/specs/reference/schema.json",
        "../../../specs/reference/staged.md": "../../../specs/reference/staged.md",
        "../../../../specs/reference/guide%20%26%20notes.md": "../../../../specs/reference/guide%20%26%20notes.md",
        "../overview.md?lang=en&amp;view=all#intro": "../overview.html?lang=en&amp;view=all#intro",
        "../overview.html#intro": "../overview.html#intro",
        "/cops/getting-started.md?lang=en#intro": "/cops/getting-started.html?lang=en#intro",
        "../../../docs/getting-started.md": "../../getting-started.html",
        "https://example.invalid/guide.md?mode=plain#intro": "https://example.invalid/guide.md?mode=plain#intro",
        "//example.invalid/guide.md": "//example.invalid/guide.md",
        "mailto:reader@example.invalid": "mailto:reader@example.invalid",
        "#example.md": "#example.md",
        "?source=guide.md": "?source=guide.md",
    }
    page.write_text("\n".join(f"<a href='{link}'>Read</a>" for link in relative_links), encoding="utf-8")

    assert prepare_pages.process_site(site) == 0

    result = page.read_text(encoding="utf-8")
    assert result.splitlines() == [f"<a href='{link}'>Read</a>" for link in relative_links.values()]
    alias = (page.parent / "page" / "index.html").read_text(encoding="utf-8")
    for link in relative_links.values():
        if link.startswith("https://github.com/sodejm/cops/"):
            assert f"<a href='{link}'>Read</a>" in alias


@pytest.mark.parametrize("directory", [".", "section/deep"])
def test_directory_alias_preserves_relative_navigation_and_assets(tmp_path: Path, directory: str):
    """Generated aliases resolve from one level deeper than the original page."""
    page = tmp_path / directory / "guide.html"
    page.parent.mkdir(parents=True, exist_ok=True)
    site_links = [
        (
            '<a href="overview.md?view=full&amp;sort=asc#intro">',
            '<a href="../overview.html?view=full&amp;sort=asc#intro">',
        ),
        ("<a href='../topics/#intro'>", "<a href='../../topics/#intro'>"),
        ('<a href="./other.html">', '<a href=".././other.html">'),
        ('<img src="assets/diagram%20one.png?v=2">', '<img src="../assets/diagram%20one.png?v=2">'),
        ('<link href="styles/site.css">', '<link href="../styles/site.css">'),
        ('<script src="../scripts/site.js?v=3">', '<script src="../../scripts/site.js?v=3">'),
    ]
    unchanged = [
        '<a href="#intro">',
        '<a href="?view=compact#intro">',
        '<a href="/cops/other.html#intro">',
        '<a href="https://example.invalid/page.html?mode=plain#intro">',
        '<img src="//example.invalid/diagram.png">',
        '<img src="data:image/png;base64,AAAA">',
        '<img data-src="assets/placeholder.png">',
    ]
    page.write_text("\n".join([source for source, _ in site_links] + unchanged), encoding="utf-8")
    existing_index = page.parent / "overview" / "index.html"
    existing_index.parent.mkdir()
    existing_index.write_text('<a href="details.html">', encoding="utf-8")
    other = page.parent / "overview.html"
    other.write_text("<p>Overview</p>", encoding="utf-8")

    assert prepare_pages.process_site(tmp_path) == 0

    assert (
        page.read_text(encoding="utf-8").splitlines()
        == [source.replace("overview.md", "overview.html") for source, _ in site_links] + unchanged
    )
    alias = page.parent / "guide" / "index.html"
    assert alias.read_text(encoding="utf-8").splitlines() == [target for _, target in site_links] + unchanged
    assert existing_index.read_text(encoding="utf-8") == '<a href="details.html">'

    assert prepare_pages.process_site(tmp_path) == 0
    assert alias.read_text(encoding="utf-8").splitlines() == [target for _, target in site_links] + unchanged


def test_pages_workflow_uploads_built_site_with_pages_artifact_action():
    """Keep the Pages artifact upload action and generated-site path aligned."""
    workflow = (ROOT / ".github" / "workflows" / "deploy-pages.yml").read_text(encoding="utf-8")
    upload_step = workflow.split("      - name: Upload Pages artifact\n", 1)[1].split("\n      - ", 1)[0]

    assert "uses: actions/upload-pages-artifact@v5" in upload_step
    assert "path: ./_site" in upload_step
