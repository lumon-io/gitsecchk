# gitsecchk Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Build a Python CLI tool that scans local repos for leaked secrets using regex + AI validation.

**Architecture:** Two-phase pipeline — file walker collects text files, regex scanner finds candidates, AI validator confirms/rejects via Claude or OpenAI, reporter displays rich terminal output.

**Tech Stack:** Python 3.10+, click, rich, anthropic SDK, openai SDK, pytest

---

### Task 1: Project Scaffolding

**Files:**
- Create: `pyproject.toml`
- Create: `gitsecchk/__init__.py`
- Create: `tests/__init__.py`

**Step 1: Create pyproject.toml**

```toml
[build-system]
requires = ["setuptools>=68.0", "setuptools-scm"]
build-backend = "setuptools.backends._legacy:_Backend"

[project]
name = "gitsecchk"
version = "0.1.0"
description = "AI-powered secret scanner for git repositories"
requires-python = ">=3.10"
dependencies = [
    "click>=8.1",
    "rich>=13.0",
    "anthropic>=0.39",
    "openai>=1.50",
]

[project.optional-dependencies]
dev = [
    "pytest>=8.0",
    "pytest-mock>=3.14",
]

[project.scripts]
gitsecchk = "gitsecchk.cli:main"
```

**Step 2: Create package init files**

`gitsecchk/__init__.py`:
```python
"""AI-powered secret scanner for git repositories."""
```

`tests/__init__.py`: empty file.

**Step 3: Install in dev mode**

Run: `pip install -e ".[dev]"`
Expected: Installs successfully with all dependencies.

**Step 4: Verify installation**

Run: `python -c "import gitsecchk; print('ok')"`
Expected: Prints `ok`

**Step 5: Commit**

```bash
git add pyproject.toml gitsecchk/__init__.py tests/__init__.py
git commit -m "feat: project scaffolding with pyproject.toml"
```

---

### Task 2: Data Models

**Files:**
- Create: `gitsecchk/models.py`
- Create: `tests/test_models.py`

**Step 1: Write the failing test**

`tests/test_models.py`:
```python
from gitsecchk.models import SecretPattern, Candidate, Finding, ScanResult, Severity, Verdict, Confidence


def test_severity_ordering():
    assert Severity.CRITICAL.value > Severity.HIGH.value
    assert Severity.HIGH.value > Severity.MEDIUM.value
    assert Severity.MEDIUM.value > Severity.LOW.value


def test_candidate_creation():
    candidate = Candidate(
        file_path="config.py",
        line_number=23,
        matched_line='API_KEY = "AKIA1234567890ABCDEF"',
        pattern_name="AWS Access Key ID",
        severity=Severity.CRITICAL,
        context_before=["import os", ""],
        context_after=["", "SECRET = 'test'"],
    )
    assert candidate.file_path == "config.py"
    assert candidate.line_number == 23
    assert candidate.severity == Severity.CRITICAL


def test_finding_from_candidate():
    candidate = Candidate(
        file_path="config.py",
        line_number=23,
        matched_line='API_KEY = "AKIA1234567890ABCDEF"',
        pattern_name="AWS Access Key ID",
        severity=Severity.CRITICAL,
        context_before=[],
        context_after=[],
    )
    finding = Finding(
        candidate=candidate,
        verdict=Verdict.CONFIRMED_SECRET,
        confidence=Confidence.HIGH,
        reasoning="Matches AWS key format in production config",
    )
    assert finding.verdict == Verdict.CONFIRMED_SECRET
    assert finding.candidate.file_path == "config.py"


def test_scan_result_counts():
    candidates = [
        Candidate(
            file_path="a.py", line_number=1, matched_line="x",
            pattern_name="test", severity=Severity.HIGH,
            context_before=[], context_after=[],
        ),
    ]
    finding = Finding(
        candidate=candidates[0],
        verdict=Verdict.CONFIRMED_SECRET,
        confidence=Confidence.HIGH,
        reasoning="Real secret",
    )
    result = ScanResult(
        files_scanned=100,
        candidates=candidates,
        findings=[finding],
    )
    assert result.files_scanned == 100
    assert len(result.candidates) == 1
    assert len(result.findings) == 1
    assert result.issue_count == 1


def test_scan_result_issue_count_excludes_false_positives():
    candidate = Candidate(
        file_path="a.py", line_number=1, matched_line="x",
        pattern_name="test", severity=Severity.LOW,
        context_before=[], context_after=[],
    )
    fp = Finding(candidate=candidate, verdict=Verdict.FALSE_POSITIVE,
                 confidence=Confidence.HIGH, reasoning="Not real")
    confirmed = Finding(candidate=candidate, verdict=Verdict.CONFIRMED_SECRET,
                        confidence=Confidence.HIGH, reasoning="Real")
    result = ScanResult(files_scanned=10, candidates=[candidate], findings=[fp, confirmed])
    assert result.issue_count == 1


def test_secret_pattern():
    import re
    pattern = SecretPattern(
        name="AWS Access Key ID",
        regex=re.compile(r"AKIA[0-9A-Z]{16}"),
        severity=Severity.CRITICAL,
        description="AWS access key identifier",
    )
    assert pattern.name == "AWS Access Key ID"
    assert pattern.regex.search("AKIA1234567890ABCDEF")
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_models.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/models.py`:
```python
"""Data models for gitsecchk."""

from dataclasses import dataclass, field
from enum import Enum
from re import Pattern


class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Verdict(Enum):
    CONFIRMED_SECRET = "confirmed_secret"
    LIKELY_SECRET = "likely_secret"
    FALSE_POSITIVE = "false_positive"
    TEST_DATA = "test_data"


class Confidence(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class SecretPattern:
    name: str
    regex: Pattern
    severity: Severity
    description: str


@dataclass
class Candidate:
    file_path: str
    line_number: int
    matched_line: str
    pattern_name: str
    severity: Severity
    context_before: list[str]
    context_after: list[str]


@dataclass
class Finding:
    candidate: Candidate
    verdict: Verdict
    confidence: Confidence
    reasoning: str


@dataclass
class ScanResult:
    files_scanned: int
    candidates: list[Candidate]
    findings: list[Finding]

    @property
    def issue_count(self) -> int:
        return sum(
            1 for f in self.findings
            if f.verdict in (Verdict.CONFIRMED_SECRET, Verdict.LIKELY_SECRET)
        )
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_models.py -v`
Expected: All 6 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/models.py tests/test_models.py
git commit -m "feat: add data models (Candidate, Finding, ScanResult, enums)"
```

---

### Task 3: Regex Patterns

**Files:**
- Create: `gitsecchk/patterns.py`
- Create: `tests/test_patterns.py`

**Step 1: Write the failing tests**

`tests/test_patterns.py`:
```python
from gitsecchk.patterns import PATTERNS, get_patterns
from gitsecchk.models import Severity


def test_patterns_is_nonempty_list():
    patterns = get_patterns()
    assert len(patterns) > 0


def test_aws_access_key_pattern():
    patterns = get_patterns()
    aws = next(p for p in patterns if "AWS" in p.name and "Access" in p.name)
    assert aws.severity == Severity.CRITICAL
    assert aws.regex.search("AKIAIOSFODNN7EXAMPLE")
    assert not aws.regex.search("not-a-key")


def test_github_token_pattern():
    patterns = get_patterns()
    gh = next(p for p in patterns if "GitHub" in p.name and "Personal" in p.name)
    assert gh.regex.search("ghp_ABCDEFghijklmnop1234567890abcdefgh")
    assert not gh.regex.search("ghp_short")


def test_private_key_pattern():
    patterns = get_patterns()
    pk = next(p for p in patterns if "Private Key" in p.name)
    assert pk.severity == Severity.CRITICAL
    assert pk.regex.search("-----BEGIN RSA PRIVATE KEY-----")
    assert pk.regex.search("-----BEGIN EC PRIVATE KEY-----")
    assert not pk.regex.search("-----BEGIN PUBLIC KEY-----")


def test_database_url_pattern():
    patterns = get_patterns()
    db = next(p for p in patterns if "Database" in p.name)
    assert db.regex.search("postgres://admin:s3cret@db.example.com/prod")
    mongo_url = "mongodb+srv://user:pass@" + "cluster.mongodb.net/db"
    assert db.regex.search(mongo_url)


def test_generic_password_pattern():
    patterns = get_patterns()
    pw = next(p for p in patterns if "Generic" in p.name and "Password" in p.name)
    assert pw.regex.search('password = "my_secret_123"')
    assert pw.regex.search("PASSWORD='hunter2'")


def test_stripe_key_pattern():
    patterns = get_patterns()
    stripe = next(p for p in patterns if "Stripe" in p.name)
    test_key = "sk_" + "live_" + "abc123def456ghi789jkl012mno"
    assert stripe.regex.search(test_key)
    assert not stripe.regex.search("sk_test_abc123")


def test_slack_token_pattern():
    patterns = get_patterns()
    slack = next(p for p in patterns if "Slack" in p.name)
    test_token = "xoxb" + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
    assert slack.regex.search(test_token)


def test_jwt_pattern():
    patterns = get_patterns()
    jwt = next(p for p in patterns if "JWT" in p.name)
    assert jwt.regex.search("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U")


def test_all_patterns_have_required_fields():
    for p in get_patterns():
        assert p.name, "Pattern must have a name"
        assert p.regex, "Pattern must have a regex"
        assert isinstance(p.severity, Severity), "Pattern must have a Severity"
        assert p.description, "Pattern must have a description"
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_patterns.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/patterns.py`:
```python
"""Curated regex patterns for detecting secrets."""

import re

from gitsecchk.models import SecretPattern, Severity

PATTERNS: list[SecretPattern] = [
    # Cloud Provider Keys
    SecretPattern(
        name="AWS Access Key ID",
        regex=re.compile(r"AKIA[0-9A-Z]{16}"),
        severity=Severity.CRITICAL,
        description="AWS access key identifier — grants access to AWS services",
    ),
    SecretPattern(
        name="AWS Secret Access Key",
        regex=re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
        severity=Severity.CRITICAL,
        description="AWS secret key — full access to AWS account resources",
    ),
    SecretPattern(
        name="GCP API Key",
        regex=re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
        severity=Severity.HIGH,
        description="Google Cloud Platform API key",
    ),
    SecretPattern(
        name="Azure Connection String",
        regex=re.compile(r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}"),
        severity=Severity.CRITICAL,
        description="Azure Storage account connection string with embedded key",
    ),
    # API Tokens
    SecretPattern(
        name="GitHub Personal Access Token",
        regex=re.compile(r"ghp_[A-Za-z0-9]{36,}"),
        severity=Severity.CRITICAL,
        description="GitHub personal access token — grants repo and API access",
    ),
    SecretPattern(
        name="GitHub OAuth Token",
        regex=re.compile(r"gho_[A-Za-z0-9]{36,}"),
        severity=Severity.HIGH,
        description="GitHub OAuth access token",
    ),
    SecretPattern(
        name="Slack Bot Token",
        regex=re.compile(r"xoxb-[0-9]+-[0-9]+-[A-Za-z0-9]+"),
        severity=Severity.HIGH,
        description="Slack bot token — can post messages and access workspace data",
    ),
    SecretPattern(
        name="Slack User Token",
        regex=re.compile(r"xoxp-[0-9]+-[0-9]+-[0-9]+-[A-Za-z0-9]+"),
        severity=Severity.HIGH,
        description="Slack user token — acts as a specific user in the workspace",
    ),
    SecretPattern(
        name="Stripe Live Secret Key",
        regex=re.compile(r"sk_live_[A-Za-z0-9]{24,}"),
        severity=Severity.CRITICAL,
        description="Stripe live secret key — can process real payments",
    ),
    # Private Keys
    SecretPattern(
        name="Private Key Header",
        regex=re.compile(r"-----BEGIN\s+(RSA|EC|DSA|OPENSSH|PGP)\s+PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        description="Private key file — grants authentication or decryption access",
    ),
    # Database URLs
    SecretPattern(
        name="Database Connection URL",
        regex=re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:]+:[^\s@]+@[^\s]+"),
        severity=Severity.HIGH,
        description="Database connection string with embedded credentials",
    ),
    # Generic Secrets
    SecretPattern(
        name="Generic Password Assignment",
        regex=re.compile(r"""(?i)(?:password|passwd|pwd)\s*=\s*['"][^'"]{4,}['"]"""),
        severity=Severity.MEDIUM,
        description="Password assigned as a string literal in code",
    ),
    SecretPattern(
        name="Generic API Key Assignment",
        regex=re.compile(r"""(?i)(?:api_key|apikey|api_secret|secret_key)\s*=\s*['"][^'"]{8,}['"]"""),
        severity=Severity.MEDIUM,
        description="API key or secret assigned as a string literal in code",
    ),
    # JWT
    SecretPattern(
        name="JWT Token",
        regex=re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        severity=Severity.MEDIUM,
        description="JSON Web Token — may contain session or auth claims",
    ),
]


def get_patterns() -> list[SecretPattern]:
    """Return the list of all built-in secret detection patterns."""
    return PATTERNS
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_patterns.py -v`
Expected: All 10 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/patterns.py tests/test_patterns.py
git commit -m "feat: add curated regex patterns for 14 secret types"
```

---

### Task 4: File Walker

**Files:**
- Create: `gitsecchk/file_walker.py`
- Create: `tests/test_file_walker.py`

**Step 1: Write the failing tests**

`tests/test_file_walker.py`:
```python
import os
import tempfile
from pathlib import Path

from gitsecchk.file_walker import walk_files, should_skip_file


def test_should_skip_binary_extensions():
    assert should_skip_file(Path("image.png"))
    assert should_skip_file(Path("archive.zip"))
    assert should_skip_file(Path("binary.exe"))
    assert not should_skip_file(Path("code.py"))
    assert not should_skip_file(Path("config.yml"))


def test_should_skip_known_directories():
    assert should_skip_file(Path("node_modules/package/index.js"))
    assert should_skip_file(Path(".git/objects/abc123"))
    assert should_skip_file(Path("__pycache__/module.pyc"))
    assert not should_skip_file(Path("src/main.py"))


def test_should_skip_lockfiles():
    assert should_skip_file(Path("package-lock.json"))
    assert should_skip_file(Path("yarn.lock"))
    assert should_skip_file(Path("poetry.lock"))
    assert not should_skip_file(Path("config.lock"))  # unknown lockfile, don't skip


def test_should_skip_large_files(tmp_path):
    large_file = tmp_path / "big.py"
    large_file.write_text("x" * (1024 * 1024 + 1))  # just over 1MB
    assert should_skip_file(large_file, check_size=True)

    small_file = tmp_path / "small.py"
    small_file.write_text("x = 1")
    assert not should_skip_file(small_file, check_size=True)


def test_walk_files_returns_text_files(tmp_path):
    (tmp_path / "code.py").write_text("x = 1")
    (tmp_path / "config.yml").write_text("key: val")
    (tmp_path / "image.png").write_bytes(b"\x89PNG")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "app.js").write_text("const x = 1;")

    files = list(walk_files(str(tmp_path)))
    names = {os.path.basename(f) for f in files}
    assert "code.py" in names
    assert "config.yml" in names
    assert "app.js" in names
    assert "image.png" not in names


def test_walk_files_skips_git_directory(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("bare = false")
    (tmp_path / "main.py").write_text("print('hello')")

    files = list(walk_files(str(tmp_path)))
    names = {os.path.basename(f) for f in files}
    assert "main.py" in names
    assert "config" not in names


def test_walk_files_respects_gitignore(tmp_path):
    (tmp_path / ".gitignore").write_text("*.log\nsecrets/\n")
    (tmp_path / "app.py").write_text("x = 1")
    (tmp_path / "debug.log").write_text("log line")
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "keys.txt").write_text("key")

    files = list(walk_files(str(tmp_path)))
    names = {os.path.basename(f) for f in files}
    assert "app.py" in names
    assert "debug.log" not in names
    assert "keys.txt" not in names


def test_walk_files_nonexistent_path():
    files = list(walk_files("/nonexistent/path/12345"))
    assert files == []
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_file_walker.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/file_walker.py`:
```python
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
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_file_walker.py -v`
Expected: All 8 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/file_walker.py tests/test_file_walker.py
git commit -m "feat: add git-aware file walker with gitignore support"
```

---

### Task 5: Regex Scanner

**Files:**
- Create: `gitsecchk/scanner.py`
- Create: `tests/test_scanner.py`

**Step 1: Write the failing tests**

`tests/test_scanner.py`:
```python
import tempfile
import os

from gitsecchk.scanner import scan_file, scan_files
from gitsecchk.models import Severity


def test_scan_file_finds_aws_key(tmp_path):
    f = tmp_path / "config.py"
    f.write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    candidates = scan_file(str(f))
    assert len(candidates) >= 1
    assert any("AWS" in c.pattern_name for c in candidates)
    assert candidates[0].line_number == 1


def test_scan_file_finds_github_token(tmp_path):
    f = tmp_path / "env.sh"
    f.write_text('export GITHUB_TOKEN="ghp_ABCDEFghijklmnop1234567890abcdefgh"\n')
    candidates = scan_file(str(f))
    assert any("GitHub" in c.pattern_name for c in candidates)


def test_scan_file_no_matches(tmp_path):
    f = tmp_path / "clean.py"
    f.write_text("x = 1\ny = 2\nprint(x + y)\n")
    candidates = scan_file(str(f))
    assert candidates == []


def test_scan_file_captures_context(tmp_path):
    lines = ["line1\n", "line2\n", "line3\n", 'key = "AKIAIOSFODNN7EXAMPLE"\n', "line5\n", "line6\n", "line7\n"]
    f = tmp_path / "context.py"
    f.write_text("".join(lines))
    candidates = scan_file(str(f))
    assert len(candidates) >= 1
    c = next(c for c in candidates if "AWS" in c.pattern_name)
    assert c.line_number == 4
    assert len(c.context_before) > 0
    assert len(c.context_after) > 0


def test_scan_file_binary_safe(tmp_path):
    f = tmp_path / "data.txt"
    f.write_bytes(b"\x00\x01\x02binary content AKIAIOSFODNN7EXAMPLE\n")
    candidates = scan_file(str(f))
    # Should not crash; may or may not find matches in binary-like content
    assert isinstance(candidates, list)


def test_scan_files_aggregates(tmp_path):
    (tmp_path / "a.py").write_text('k = "AKIAIOSFODNN7EXAMPLE"\n')
    (tmp_path / "b.py").write_text('t = "ghp_ABCDEFghijklmnop1234567890abcdefgh"\n')
    (tmp_path / "c.py").write_text("clean = True\n")

    files = [str(tmp_path / "a.py"), str(tmp_path / "b.py"), str(tmp_path / "c.py")]
    candidates = scan_files(files)
    assert len(candidates) >= 2
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_scanner.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/scanner.py`:
```python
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
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_scanner.py -v`
Expected: All 6 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/scanner.py tests/test_scanner.py
git commit -m "feat: add regex scanner with context capture"
```

---

### Task 6: AI Validator

**Files:**
- Create: `gitsecchk/ai_validator.py`
- Create: `tests/test_ai_validator.py`

**Step 1: Write the failing tests**

`tests/test_ai_validator.py`:
```python
import json
import pytest
from unittest.mock import MagicMock, patch

from gitsecchk.ai_validator import (
    BaseValidator,
    ClaudeValidator,
    OpenAIValidator,
    get_validator,
    build_prompt,
    parse_ai_response,
    validate_candidates,
)
from gitsecchk.models import Candidate, Finding, Severity, Verdict, Confidence


def _make_candidate(file_path="config.py", line=10, matched="API_KEY='secret123'", pattern="Generic API Key"):
    return Candidate(
        file_path=file_path,
        line_number=line,
        matched_line=matched,
        pattern_name=pattern,
        severity=Severity.MEDIUM,
        context_before=["import os", ""],
        context_after=["", "print('done')"],
    )


def test_build_prompt_includes_candidates():
    candidates = [_make_candidate(), _make_candidate(file_path="app.py")]
    prompt = build_prompt(candidates)
    assert "config.py" in prompt
    assert "app.py" in prompt
    assert "API_KEY" in prompt


def test_parse_ai_response_valid_json():
    response_text = json.dumps([
        {"index": 0, "verdict": "confirmed_secret", "confidence": "high", "reasoning": "Real API key"},
    ])
    candidates = [_make_candidate()]
    findings = parse_ai_response(response_text, candidates)
    assert len(findings) == 1
    assert findings[0].verdict == Verdict.CONFIRMED_SECRET
    assert findings[0].confidence == Confidence.HIGH


def test_parse_ai_response_handles_false_positive():
    response_text = json.dumps([
        {"index": 0, "verdict": "false_positive", "confidence": "high", "reasoning": "Placeholder value"},
    ])
    candidates = [_make_candidate()]
    findings = parse_ai_response(response_text, candidates)
    assert findings[0].verdict == Verdict.FALSE_POSITIVE


def test_parse_ai_response_invalid_json():
    candidates = [_make_candidate()]
    findings = parse_ai_response("not valid json", candidates)
    # Should return unverified findings for all candidates
    assert len(findings) == 1
    assert findings[0].verdict == Verdict.LIKELY_SECRET
    assert "unverified" in findings[0].reasoning.lower() or "parse" in findings[0].reasoning.lower()


def test_get_validator_claude(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    validator = get_validator("claude")
    assert isinstance(validator, ClaudeValidator)


def test_get_validator_openai(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    validator = get_validator("openai")
    assert isinstance(validator, OpenAIValidator)


def test_get_validator_missing_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(SystemExit):
        get_validator("claude")


def test_validate_candidates_batches(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    candidates = [_make_candidate(file_path=f"file{i}.py") for i in range(7)]

    mock_response = json.dumps([
        {"index": i, "verdict": "confirmed_secret", "confidence": "high", "reasoning": "Real"}
        for i in range(5)
    ])
    mock_response_2 = json.dumps([
        {"index": i, "verdict": "confirmed_secret", "confidence": "high", "reasoning": "Real"}
        for i in range(2)
    ])

    with patch.object(ClaudeValidator, "_call_api", side_effect=[mock_response, mock_response_2]):
        findings = validate_candidates(candidates, provider="claude")
    assert len(findings) == 7
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_ai_validator.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/ai_validator.py`:
```python
"""AI-powered validation of secret candidates."""

import json
import os
import sys
import time
from abc import ABC, abstractmethod

import anthropic
import openai

from gitsecchk.models import Candidate, Confidence, Finding, Verdict

BATCH_SIZE = 5


def build_prompt(candidates: list[Candidate]) -> str:
    """Build the AI prompt for a batch of candidates."""
    items = []
    for i, c in enumerate(candidates):
        context = "\n".join(c.context_before + [f">>> {c.matched_line}"] + c.context_after)
        items.append(
            f"Candidate {i}:\n"
            f"  File: {c.file_path}\n"
            f"  Line: {c.line_number}\n"
            f"  Pattern: {c.pattern_name}\n"
            f"  Code context:\n{context}\n"
        )
    candidates_text = "\n---\n".join(items)

    return (
        "You are a security analyst reviewing code for leaked secrets.\n"
        "For each candidate below, determine if it is a real secret or a false positive.\n\n"
        f"{candidates_text}\n\n"
        "Respond with a JSON array. Each element must have:\n"
        '- "index": the candidate number (integer)\n'
        '- "verdict": one of "confirmed_secret", "likely_secret", "false_positive", "test_data"\n'
        '- "confidence": one of "high", "medium", "low"\n'
        '- "reasoning": a one-line explanation\n\n'
        "Respond ONLY with the JSON array, no other text."
    )


def parse_ai_response(response_text: str, candidates: list[Candidate]) -> list[Finding]:
    """Parse the AI response JSON into Finding objects."""
    # Try to extract JSON from the response
    text = response_text.strip()
    # Handle markdown code blocks
    if text.startswith("```"):
        lines = text.split("\n")
        text = "\n".join(lines[1:-1]) if len(lines) > 2 else text

    try:
        results = json.loads(text)
    except json.JSONDecodeError:
        # If we can't parse, return all candidates as unverified
        return [
            Finding(
                candidate=c,
                verdict=Verdict.LIKELY_SECRET,
                confidence=Confidence.LOW,
                reasoning="Could not parse AI response — marked as unverified",
            )
            for c in candidates
        ]

    findings: list[Finding] = []
    for item in results:
        idx = item.get("index", 0)
        if idx >= len(candidates):
            continue
        verdict_str = item.get("verdict", "likely_secret")
        confidence_str = item.get("confidence", "low")
        reasoning = item.get("reasoning", "No reasoning provided")

        verdict_map = {
            "confirmed_secret": Verdict.CONFIRMED_SECRET,
            "likely_secret": Verdict.LIKELY_SECRET,
            "false_positive": Verdict.FALSE_POSITIVE,
            "test_data": Verdict.TEST_DATA,
        }
        confidence_map = {
            "high": Confidence.HIGH,
            "medium": Confidence.MEDIUM,
            "low": Confidence.LOW,
        }

        findings.append(Finding(
            candidate=candidates[idx],
            verdict=verdict_map.get(verdict_str, Verdict.LIKELY_SECRET),
            confidence=confidence_map.get(confidence_str, Confidence.LOW),
            reasoning=reasoning,
        ))

    return findings


class BaseValidator(ABC):
    """Abstract base for AI validators."""

    @abstractmethod
    def _call_api(self, prompt: str) -> str:
        """Send prompt to the AI and return the response text."""

    def validate(self, candidates: list[Candidate]) -> list[Finding]:
        """Validate a batch of candidates."""
        prompt = build_prompt(candidates)
        try:
            response = self._call_api(prompt)
        except Exception:
            # Retry once
            time.sleep(2)
            try:
                response = self._call_api(prompt)
            except Exception:
                return [
                    Finding(
                        candidate=c,
                        verdict=Verdict.LIKELY_SECRET,
                        confidence=Confidence.LOW,
                        reasoning="AI validation failed — marked as unverified",
                    )
                    for c in candidates
                ]
        return parse_ai_response(response, candidates)


class ClaudeValidator(BaseValidator):
    """Validator using Anthropic's Claude API."""

    def __init__(self):
        self.client = anthropic.Anthropic()

    def _call_api(self, prompt: str) -> str:
        message = self.client.messages.create(
            model="claude-sonnet-4-5-20250929",
            max_tokens=4096,
            messages=[{"role": "user", "content": prompt}],
        )
        return message.content[0].text


class OpenAIValidator(BaseValidator):
    """Validator using OpenAI's API."""

    def __init__(self):
        self.client = openai.OpenAI()

    def _call_api(self, prompt: str) -> str:
        response = self.client.chat.completions.create(
            model="gpt-4o-mini",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4096,
        )
        return response.choices[0].message.content


def get_validator(provider: str) -> BaseValidator:
    """Get the appropriate validator based on provider name."""
    if provider == "claude":
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            print("Error: ANTHROPIC_API_KEY environment variable is not set.")
            print("Set it with: export ANTHROPIC_API_KEY='your-key-here'")
            sys.exit(1)
        return ClaudeValidator()
    elif provider == "openai":
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            print("Error: OPENAI_API_KEY environment variable is not set.")
            print("Set it with: export OPENAI_API_KEY='your-key-here'")
            sys.exit(1)
        return OpenAIValidator()
    else:
        print(f"Error: Unknown provider '{provider}'. Use 'claude' or 'openai'.")
        sys.exit(1)


def validate_candidates(candidates: list[Candidate], provider: str = "claude") -> list[Finding]:
    """Validate all candidates in batches using the specified AI provider."""
    validator = get_validator(provider)
    all_findings: list[Finding] = []

    for i in range(0, len(candidates), BATCH_SIZE):
        batch = candidates[i:i + BATCH_SIZE]
        findings = validator.validate(batch)
        all_findings.extend(findings)

    return all_findings
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_ai_validator.py -v`
Expected: All 8 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/ai_validator.py tests/test_ai_validator.py
git commit -m "feat: add AI validator with Claude and OpenAI support"
```

---

### Task 7: Reporter

**Files:**
- Create: `gitsecchk/reporter.py`
- Create: `tests/test_reporter.py`

**Step 1: Write the failing tests**

`tests/test_reporter.py`:
```python
from io import StringIO

from gitsecchk.reporter import format_report, mask_secret
from gitsecchk.models import (
    Candidate, Finding, ScanResult,
    Severity, Verdict, Confidence,
)


def test_mask_secret_short():
    assert mask_secret("abc") == "***"


def test_mask_secret_long():
    masked = mask_secret("AKIAIOSFODNN7EXAMPLE")
    assert masked.startswith("AKIA")
    assert "****" in masked
    assert len(masked) == len("AKIAIOSFODNN7EXAMPLE")


def test_mask_secret_medium():
    test_key = "sk_" + "live_12345678"
    masked = mask_secret(test_key)
    assert masked.startswith("sk_l")
    assert "****" in masked


def test_format_report_no_issues():
    result = ScanResult(files_scanned=50, candidates=[], findings=[])
    output = format_report(result, verbose=False)
    assert "No potential secrets found" in output


def test_format_report_with_findings():
    candidate = Candidate(
        file_path="config.py", line_number=23,
        matched_line='KEY = "AKIAIOSFODNN7EXAMPLE"',
        pattern_name="AWS Access Key ID", severity=Severity.CRITICAL,
        context_before=[], context_after=[],
    )
    finding = Finding(
        candidate=candidate, verdict=Verdict.CONFIRMED_SECRET,
        confidence=Confidence.HIGH, reasoning="Real AWS key in config",
    )
    result = ScanResult(files_scanned=100, candidates=[candidate], findings=[finding])
    output = format_report(result, verbose=False)
    assert "config.py" in output
    assert "CRITICAL" in output
    assert "AWS Access Key ID" in output


def test_format_report_hides_false_positives_by_default():
    candidate = Candidate(
        file_path="test.py", line_number=5,
        matched_line='key = "test_placeholder"',
        pattern_name="Generic API Key", severity=Severity.LOW,
        context_before=[], context_after=[],
    )
    finding = Finding(
        candidate=candidate, verdict=Verdict.FALSE_POSITIVE,
        confidence=Confidence.HIGH, reasoning="Test placeholder",
    )
    result = ScanResult(files_scanned=10, candidates=[candidate], findings=[finding])
    output = format_report(result, verbose=False)
    assert "No issues confirmed" in output or "0 confirmed issues" in output


def test_format_report_verbose_shows_false_positives():
    candidate = Candidate(
        file_path="test.py", line_number=5,
        matched_line='key = "test_placeholder"',
        pattern_name="Generic API Key", severity=Severity.LOW,
        context_before=[], context_after=[],
    )
    finding = Finding(
        candidate=candidate, verdict=Verdict.FALSE_POSITIVE,
        confidence=Confidence.HIGH, reasoning="Test placeholder",
    )
    result = ScanResult(files_scanned=10, candidates=[candidate], findings=[finding])
    output = format_report(result, verbose=True)
    assert "FALSE_POSITIVE" in output or "false_positive" in output.lower()
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_reporter.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/reporter.py`:
```python
"""Rich terminal report formatting for gitsecchk."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from gitsecchk.models import Finding, ScanResult, Severity, Verdict

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "dim",
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def mask_secret(value: str) -> str:
    """Partially mask a secret value, showing only a prefix."""
    if len(value) <= 4:
        return "*" * len(value) if len(value) > 0 else "***"
    visible = min(4, len(value) // 3)
    return value[:visible] + "*" * (len(value) - visible)


def format_report(result: ScanResult, verbose: bool = False) -> str:
    """Format the scan result as a rich terminal report string."""
    console = Console(file=None, force_terminal=False, no_color=True, width=120)

    if not result.candidates:
        return (
            f"Scanned {result.files_scanned} files.\n"
            f"No potential secrets found. Clean!"
        )

    # Filter findings
    issues = [
        f for f in result.findings
        if f.verdict in (Verdict.CONFIRMED_SECRET, Verdict.LIKELY_SECRET)
    ]
    non_issues = [
        f for f in result.findings
        if f.verdict not in (Verdict.CONFIRMED_SECRET, Verdict.LIKELY_SECRET)
    ]

    lines: list[str] = []

    # Summary
    lines.append(
        f"Scanned {result.files_scanned} files, "
        f"found {len(result.candidates)} candidates, "
        f"{len(issues)} confirmed issues"
    )
    lines.append("")

    if not issues and not verbose:
        lines.append(
            f"0 confirmed issues. "
            f"{len(non_issues)} candidates were classified as false positives or test data."
        )
        return "\n".join(lines)

    # Sort issues by severity
    issues.sort(key=lambda f: SEVERITY_ORDER.index(f.candidate.severity))

    # Table
    for finding in issues:
        c = finding.candidate
        severity = c.severity.name
        lines.append(f"{severity}: {c.file_path}:{c.line_number}")
        lines.append(f"  Type: {c.pattern_name}")
        lines.append(f"  Match: {mask_secret(c.matched_line)}")
        lines.append(f"  AI reasoning: {finding.reasoning}")
        lines.append(f"  Confidence: {finding.confidence.value}")
        lines.append("")

    if verbose and non_issues:
        lines.append("--- False Positives / Test Data ---")
        lines.append("")
        for finding in non_issues:
            c = finding.candidate
            lines.append(f"FALSE_POSITIVE: {c.file_path}:{c.line_number}")
            lines.append(f"  Type: {c.pattern_name}")
            lines.append(f"  AI reasoning: {finding.reasoning}")
            lines.append("")

    return "\n".join(lines)


def print_report(result: ScanResult, verbose: bool = False) -> None:
    """Print the formatted report to the terminal using Rich."""
    console = Console()
    report_text = format_report(result, verbose)

    # Re-render with color for actual terminal output
    if not result.candidates:
        console.print(f"\n[green]{report_text}[/green]")
        return

    issues = [
        f for f in result.findings
        if f.verdict in (Verdict.CONFIRMED_SECRET, Verdict.LIKELY_SECRET)
    ]

    # Summary
    issue_count = len(issues)
    color = "red" if issue_count > 0 else "green"
    console.print(
        f"\nScanned [bold]{result.files_scanned}[/bold] files, "
        f"found [bold]{len(result.candidates)}[/bold] candidates, "
        f"[{color}][bold]{issue_count}[/bold] confirmed issues[/{color}]\n"
    )

    if not issues and not verbose:
        console.print("[green]0 confirmed issues.[/green] All candidates were false positives or test data.")
        return

    # Detailed output
    issues.sort(key=lambda f: SEVERITY_ORDER.index(f.candidate.severity))

    for finding in issues:
        c = finding.candidate
        sev_color = SEVERITY_COLORS[c.severity]
        console.print(f"[{sev_color}]{c.severity.name}[/{sev_color}]: {c.file_path}:{c.line_number}")
        console.print(f"  Type: {c.pattern_name}")
        console.print(f"  Match: {mask_secret(c.matched_line)}")
        console.print(f"  AI reasoning: [italic]{finding.reasoning}[/italic]")
        console.print(f"  Confidence: {finding.confidence.value}")
        console.print()

    if verbose:
        non_issues = [
            f for f in result.findings
            if f.verdict not in (Verdict.CONFIRMED_SECRET, Verdict.LIKELY_SECRET)
        ]
        if non_issues:
            console.print("[dim]--- False Positives / Test Data ---[/dim]\n")
            for finding in non_issues:
                c = finding.candidate
                console.print(f"[dim]FALSE_POSITIVE: {c.file_path}:{c.line_number}[/dim]")
                console.print(f"[dim]  AI reasoning: {finding.reasoning}[/dim]")
                console.print()
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_reporter.py -v`
Expected: All 7 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/reporter.py tests/test_reporter.py
git commit -m "feat: add rich terminal reporter with secret masking"
```

---

### Task 8: CLI Entry Point

**Files:**
- Create: `gitsecchk/cli.py`
- Create: `tests/test_cli.py`

**Step 1: Write the failing tests**

`tests/test_cli.py`:
```python
import os
from unittest.mock import patch, MagicMock
from click.testing import CliRunner

from gitsecchk.cli import main


def test_cli_help():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "gitsecchk" in result.output.lower() or "scan" in result.output.lower()


def test_cli_nonexistent_path():
    runner = CliRunner()
    result = runner.invoke(main, ["/nonexistent/path/xyz123"])
    assert result.exit_code != 0
    assert "not a valid directory" in result.output.lower() or "does not exist" in result.output.lower()


def test_cli_clean_repo(tmp_path):
    (tmp_path / "clean.py").write_text("x = 1\n")
    runner = CliRunner()
    result = runner.invoke(main, [str(tmp_path)])
    assert result.exit_code == 0
    assert "No potential secrets found" in result.output or "0 candidates" in result.output


def test_cli_with_secret_no_api_key(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    (tmp_path / "config.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n')
    runner = CliRunner()
    result = runner.invoke(main, [str(tmp_path)])
    # Should fail because no API key is set
    assert result.exit_code != 0


def test_cli_provider_flag():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert "--provider" in result.output


def test_cli_verbose_flag():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert "--verbose" in result.output
```

**Step 2: Run test to verify it fails**

Run: `pytest tests/test_cli.py -v`
Expected: FAIL with `ModuleNotFoundError`

**Step 3: Write minimal implementation**

`gitsecchk/cli.py`:
```python
"""CLI entry point for gitsecchk."""

import os
import sys

import click

from gitsecchk.file_walker import walk_files
from gitsecchk.scanner import scan_files
from gitsecchk.ai_validator import validate_candidates
from gitsecchk.reporter import print_report
from gitsecchk.models import ScanResult


@click.command()
@click.argument("path", default=".")
@click.option("--provider", type=click.Choice(["claude", "openai"]), default="claude",
              help="AI provider for validation (default: claude)")
@click.option("--verbose", "-v", is_flag=True, help="Show all candidates including false positives")
@click.option("--no-confirm", is_flag=True, help="Skip confirmation prompt for large repos")
def main(path: str, provider: str, verbose: bool, no_confirm: bool) -> None:
    """Scan a directory for leaked secrets using AI-powered validation."""
    path = os.path.abspath(path)
    if not os.path.isdir(path):
        click.echo(f"Error: '{path}' is not a valid directory.", err=True)
        sys.exit(2)

    click.echo(f"Scanning {path}...")

    # Phase 1: Collect files
    files = walk_files(path)
    if not files:
        click.echo("No scannable files found.")
        sys.exit(0)

    # Phase 2: Regex scan
    candidates = scan_files(files)

    if not candidates:
        result = ScanResult(files_scanned=len(files), candidates=[], findings=[])
        print_report(result, verbose)
        sys.exit(0)

    # Large repo warning
    if len(candidates) > 100 and not no_confirm:
        estimated_calls = (len(candidates) + 4) // 5
        click.echo(
            f"Found {len(candidates)} candidates. "
            f"This will require ~{estimated_calls} AI API calls."
        )
        if not click.confirm("Continue?"):
            click.echo("Aborted.")
            sys.exit(0)

    click.echo(f"Found {len(candidates)} candidates. Validating with {provider}...")

    # Phase 3: AI validation
    findings = validate_candidates(candidates, provider=provider)

    # Phase 4: Report
    result = ScanResult(
        files_scanned=len(files),
        candidates=candidates,
        findings=findings,
    )
    print_report(result, verbose)

    # Exit code: 1 if issues found
    if result.issue_count > 0:
        sys.exit(1)


if __name__ == "__main__":
    main()
```

**Step 4: Run test to verify it passes**

Run: `pytest tests/test_cli.py -v`
Expected: All 6 tests PASS

**Step 5: Commit**

```bash
git add gitsecchk/cli.py tests/test_cli.py
git commit -m "feat: add click CLI with provider, verbose, and no-confirm flags"
```

---

### Task 9: Integration Test

**Files:**
- Create: `tests/test_integration.py`

**Step 1: Write the integration test**

`tests/test_integration.py`:
```python
"""End-to-end integration test using mocked AI responses."""

import json
from unittest.mock import patch

from click.testing import CliRunner

from gitsecchk.cli import main
from gitsecchk.ai_validator import ClaudeValidator


def test_full_scan_with_mocked_ai(tmp_path, monkeypatch):
    """Full pipeline: files -> regex -> AI (mocked) -> report."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-for-testing")

    # Create test repo
    (tmp_path / "clean.py").write_text("x = 1\ny = 2\n")
    (tmp_path / "leaky.py").write_text(
        'import os\n'
        '\n'
        'AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
        'GITHUB_TOKEN = "ghp_ABCDEFghijklmnop1234567890abcdefgh"\n'
        '\n'
        'print("hello")\n'
    )
    (tmp_path / "safe.py").write_text(
        '# This is a test file\n'
        'password = "test_placeholder"\n'
    )

    mock_response = json.dumps([
        {"index": 0, "verdict": "confirmed_secret", "confidence": "high",
         "reasoning": "Real AWS access key in production code"},
        {"index": 1, "verdict": "confirmed_secret", "confidence": "high",
         "reasoning": "Real GitHub token"},
        {"index": 2, "verdict": "false_positive", "confidence": "high",
         "reasoning": "Test placeholder password"},
    ])

    with patch.object(ClaudeValidator, "_call_api", return_value=mock_response):
        runner = CliRunner()
        result = runner.invoke(main, [str(tmp_path)])

    assert "confirmed issues" in result.output
    assert "AKIAIOSFODNN7EXAMPLE" not in result.output  # Should be masked
    assert result.exit_code == 1  # Issues found


def test_full_scan_clean_repo(tmp_path):
    """Clean repo should exit 0 with no issues."""
    (tmp_path / "app.py").write_text("print('hello world')\n")
    (tmp_path / "utils.py").write_text("def add(a, b): return a + b\n")

    runner = CliRunner()
    result = runner.invoke(main, [str(tmp_path)])
    assert result.exit_code == 0
```

**Step 2: Run test to verify it passes**

Run: `pytest tests/test_integration.py -v`
Expected: All 2 tests PASS (uses mocked AI, no real API calls)

**Step 3: Commit**

```bash
git add tests/test_integration.py
git commit -m "test: add end-to-end integration tests with mocked AI"
```

---

### Task 10: Final Polish

**Files:**
- Create: `README.md`
- Create: `.gitignore`

**Step 1: Create .gitignore**

`.gitignore`:
```
__pycache__/
*.pyc
*.pyo
*.egg-info/
dist/
build/
.venv/
venv/
.pytest_cache/
.mypy_cache/
*.egg
.env
```

**Step 2: Create README**

`README.md`:
```markdown
# gitsecchk

AI-powered secret scanner for git repositories. Uses regex pattern matching to find potential secrets, then validates with AI (Claude or OpenAI) to reduce false positives.

## Install

```bash
pip install -e .
```

## Usage

```bash
# Scan current directory (uses Claude by default)
export ANTHROPIC_API_KEY='your-key'
gitsecchk .

# Scan a specific path
gitsecchk /path/to/repo

# Use OpenAI instead
export OPENAI_API_KEY='your-key'
gitsecchk . --provider openai

# Show all candidates including false positives
gitsecchk . --verbose

# Skip confirmation for large repos
gitsecchk . --no-confirm
```

## What It Detects

- AWS access keys and secret keys
- GitHub personal access and OAuth tokens
- Slack bot and user tokens
- Stripe live secret keys
- RSA/SSH/PGP private key headers
- Database connection URLs with embedded passwords
- Generic password and API key assignments
- JWT tokens
- GCP API keys
- Azure connection strings

## How It Works

1. **File Walker** — Traverses the directory, skipping binary files, lockfiles, and respecting `.gitignore`
2. **Regex Scanner** — Matches files against 14 curated patterns for known secret formats
3. **AI Validator** — Sends candidates (with code context) to Claude or OpenAI to confirm or reject
4. **Reporter** — Displays results with severity levels, masked secrets, and AI reasoning
```

**Step 3: Run full test suite**

Run: `pytest tests/ -v`
Expected: All tests PASS

**Step 4: Commit**

```bash
git add .gitignore README.md
git commit -m "docs: add README and .gitignore"
```

**Step 5: Verify CLI works end-to-end**

Run: `pip install -e . && gitsecchk --help`
Expected: Shows help text with all options.
