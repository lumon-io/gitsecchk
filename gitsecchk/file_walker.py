"""Git-aware file traversal for gitsecchk."""

import fnmatch
import os
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    ".mypy_cache", ".pytest_cache", ".tox", ".eggs", "dist", "build",
}

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg", ".webp",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".woff", ".woff2", ".ttf", ".eot",
    ".pyc", ".pyo", ".class", ".o",
    ".sqlite", ".db",
}

SKIP_FILENAMES = {
    "package-lock.json", "yarn.lock", "poetry.lock",
    "Pipfile.lock", "pnpm-lock.yaml", "composer.lock",
    "Gemfile.lock", "Cargo.lock",
}

MAX_FILE_SIZE = 1024 * 1024  # 1 MB


def should_skip_file(path: Path, check_size: bool = False) -> bool:
    """Return True if the file should be skipped during scanning."""
    parts = path.parts
    for part in parts:
        if part in SKIP_DIRS:
            return True

    if path.suffix.lower() in SKIP_EXTENSIONS:
        return True

    if path.name in SKIP_FILENAMES:
        return True

    if check_size and path.exists() and path.stat().st_size > MAX_FILE_SIZE:
        return True

    return False


def _parse_gitignore(repo_root: str) -> list[str]:
    """Parse .gitignore and return a list of patterns."""
    gitignore_path = os.path.join(repo_root, ".gitignore")
    if not os.path.isfile(gitignore_path):
        return []
    patterns = []
    with open(gitignore_path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                patterns.append(line)
    return patterns


def _matches_gitignore(rel_path: str, patterns: list[str]) -> bool:
    """Check if a relative path matches any gitignore pattern."""
    for pattern in patterns:
        pattern_clean = pattern.rstrip("/")
        if fnmatch.fnmatch(rel_path, pattern_clean):
            return True
        if fnmatch.fnmatch(os.path.basename(rel_path), pattern_clean):
            return True
        # Directory patterns (ending with /)
        if pattern.endswith("/"):
            for part in Path(rel_path).parts:
                if fnmatch.fnmatch(part, pattern_clean):
                    return True
    return False


def walk_files(root: str) -> list[str]:
    """Walk the directory tree and return paths to scannable text files."""
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        return []

    gitignore_patterns = _parse_gitignore(root)
    collected: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune skipped directories in-place
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

        for filename in filenames:
            full_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(full_path, root)
            file_path = Path(rel_path)

            if should_skip_file(file_path):
                continue

            if gitignore_patterns and _matches_gitignore(rel_path, gitignore_patterns):
                continue

            if Path(full_path).stat().st_size > MAX_FILE_SIZE:
                continue

            collected.append(full_path)

    return collected
