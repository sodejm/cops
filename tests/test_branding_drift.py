"""Keep retired COPS branding out of repository text and generated artifacts."""

import re
import struct
from pathlib import Path

from scripts.agent.repository_files import repository_files

ROOT = Path(__file__).resolve().parents[1]
LEGACY_BRANDING = re.compile(
    r"copilot(?:[-_]operations?[-_]plugins?[-_]for[-_]security"
    r"|[ \t]+operations?[ \t]+plugins?[ \t]+for[ \t]+security|[ \t]+visor)",
    re.IGNORECASE,
)
BINARY_EXTENSIONS = {".gif", ".ico", ".jpeg", ".jpg", ".pdf", ".png", ".pyc", ".whl", ".zip"}


def branding_violations(root: Path) -> list[str]:
    violations = []
    for path in repository_files(root, tracked_only=True):
        if path.suffix.lower() in BINARY_EXTENSIONS:
            continue
        data = path.read_bytes()
        try:
            if data.startswith((b"\xff\xfe", b"\xfe\xff")):
                content = data.decode("utf-16")
            elif b"\0" not in data:
                content = data.decode("utf-8-sig")
            else:
                continue
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(content.splitlines(), 1):
            if LEGACY_BRANDING.search(line):
                violations.append(f"{path.relative_to(root).as_posix()}:{number}: {line}")
    return violations


def test_no_legacy_branding():
    violations = branding_violations(ROOT)
    assert not violations, "Retired COPS branding found:\n" + "\n".join(violations)


def test_public_branding_uses_the_cops_logo():
    title = "COPS — Cyber Operations Playbook Suite"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    docs_home = (ROOT / "docs/index.md").read_text(encoding="utf-8")
    assert f"# {title}" in readme
    assert 'src="docs/assets/cops-logo.png"' in readme
    assert f'alt="{title}" width="180"' in readme
    assert 'src="assets/cops-logo.png"' in docs_home
    assert f'alt="{title}"' in docs_home

    with (ROOT / "docs/assets/cops-logo.png").open("rb") as logo:
        header = logo.read(24)
    assert header[:8] == bytes.fromhex("89504e470d0a1a0a")
    assert struct.unpack(">II", header[16:24]) == (1024, 1024)


def test_branding_scan_reports_archive_violations(tmp_path):
    old_name = "COPILOT OPERATIONS " + "PLUGINS FOR SECURITY"
    old_slug = "copilot-operation-" + "plugin-for-security"
    old_logo = "Copilot " + "Visor"
    clean_line = "GitHub Copilot is a supported host."

    readme = tmp_path / "README.md"
    readme.write_text(f"{clean_line}\n{old_name}\n{old_slug}\n", encoding="utf-8")
    nested = tmp_path / "docs"
    nested.mkdir()
    (nested / "logo.txt").write_text(old_logo, encoding="utf-16")
    (nested / "logo.png").write_bytes(old_logo.encode())
    for directory in (".venv", "__pycache__", "dist", "build"):
        ignored = tmp_path / directory
        ignored.mkdir()
        (ignored / "sample.txt").write_text(old_name, encoding="utf-8")

    assert branding_violations(tmp_path) == [
        f"README.md:2: {old_name}",
        f"README.md:3: {old_slug}",
        f"docs/logo.txt:1: {old_logo}",
    ]
