"""Render native plugin metadata from portable manifests and reviewed exceptions."""

import argparse
import json
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

ROOT = Path(__file__).resolve().parents[2]
OVERRIDES = Path(__file__).with_name("native_overrides.json")
COMMON = ("name", "version", "license", "description")


def parse_json(source: str):
    """Reject repeated fields at any depth before comparing host configuration."""

    def unique_object(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate JSON field")
        return result

    return json.loads(source, object_pairs_hook=unique_object)


def render(source: dict, metadata: dict) -> dict:
    common = {key: source[key] for key in COMMON}
    claude = {**common, "author": {"name": source["author"]["name"]}}
    codex = {
        **common,
        "author": source["author"],
        "skills": "./skills/",
        "interface": {
            **metadata["interface"],
            "developerName": metadata.get("developerName", source["author"]["name"]),
            **{key: source["extensions"]["com.openai"][key] for key in ("displayName", "category")},
        },
        "repository": source["repository"],
        "homepage": source["repository"],
        "keywords": source["keywords"],
    }
    for name, output in (("claude", claude), ("codex", codex)):
        for key, value in metadata.get(name, {}).items():
            if key not in {"description", "author", "keywords", "homepage", "repository"}:
                raise ValueError(f"Unexpected native override for {key}")
            if value is None:
                output.pop(key)
            else:
                output[key] = value
    return {"claude": claude, "codex": codex}


def guard(root: Path, path: Path) -> None:
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise ValueError(f"Linked plugin path: {current}")
    if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
        raise ValueError(f"Unsafe manifest: {path}")


def changes(root: Path) -> list[tuple[Path, str]]:
    metadata = parse_json(OVERRIDES.read_text(encoding="utf-8"))
    pending = []
    seen = set()
    for path in sorted(root.glob("plugins/*/*/plugin.json")):
        guard(root, path)
        source = parse_json(path.read_text(encoding="utf-8"))
        name = source["name"]
        if name != path.parent.name or name in seen or name not in metadata:
            raise ValueError(f"Unregistered or duplicate package: {path}")
        seen.add(name)
        for client, expected in render(source, metadata[name]).items():
            target = path.parent / f".{client}-plugin" / "plugin.json"
            guard(root, target)
            if not target.exists() or parse_json(target.read_text(encoding="utf-8")) != expected:
                pending.append((target, json.dumps(expected, indent=2, ensure_ascii=False) + "\n"))
    if seen != set(metadata) or len(seen) != 23:
        raise ValueError("Expected one native metadata entry per portable plugin")
    return pending


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update clean, tracked native outputs")
    args = parser.parse_args()
    pending = changes(ROOT)
    for path, _ in pending:
        relative = path.relative_to(ROOT).as_posix()
        print(relative)
        if args.write:
            subprocess.run(
                ["git", "ls-files", "--error-unmatch", "--", relative], cwd=ROOT, check=True, stdout=subprocess.DEVNULL
            )
            subprocess.run(["git", "diff", "--exit-code", "--quiet", "HEAD", "--", relative], cwd=ROOT, check=True)
    if pending and not args.write:
        raise SystemExit(1)
    for path, contents in pending:
        guard(ROOT, path)
        with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8", delete=False) as file:
            file.write(contents)
        staged = Path(file.name)
        staged.chmod(0o644)
        staged.replace(path)


if __name__ == "__main__":
    main()
