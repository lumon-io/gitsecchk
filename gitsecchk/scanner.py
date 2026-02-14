"""Regex-based secret candidate scanner."""

from gitsecchk.models import Candidate
from gitsecchk.patterns import get_patterns

CONTEXT_LINES = 5


def scan_file(file_path: str) -> list[Candidate]:
    """Scan a single file for secret candidates using regex patterns."""
    try:
        with open(file_path, encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except (OSError, PermissionError):
        return []

    candidates: list[Candidate] = []
    patterns = get_patterns()

    for line_idx, line in enumerate(lines):
        for pattern in patterns:
            if pattern.regex.search(line):
                start = max(0, line_idx - CONTEXT_LINES)
                end = min(len(lines), line_idx + CONTEXT_LINES + 1)
                candidates.append(
                    Candidate(
                        file_path=file_path,
                        line_number=line_idx + 1,
                        matched_line=line.rstrip("\n"),
                        pattern_name=pattern.name,
                        severity=pattern.severity,
                        context_before=[l.rstrip("\n") for l in lines[start:line_idx]],
                        context_after=[l.rstrip("\n") for l in lines[line_idx + 1:end]],
                    )
                )

    return candidates


def scan_files(file_paths: list[str]) -> list[Candidate]:
    """Scan multiple files and return all candidates."""
    all_candidates: list[Candidate] = []
    for path in file_paths:
        all_candidates.extend(scan_file(path))
    return all_candidates
