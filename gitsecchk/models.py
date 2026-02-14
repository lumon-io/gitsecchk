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
        return sum(1 for f in self.findings if is_actionable(f))


def is_actionable(finding: Finding) -> bool:
    """Return True if the finding should count as a confirmed issue.

    LIKELY_SECRET with LOW confidence (AI failure / parse error) is excluded
    since the AI could not actually verify it.
    """
    if finding.verdict == Verdict.CONFIRMED_SECRET:
        return True
    if finding.verdict == Verdict.LIKELY_SECRET and finding.confidence != Confidence.LOW:
        return True
    return False
