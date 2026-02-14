from io import StringIO

from gitsecchk.reporter import format_report, mask_secret
from gitsecchk.models import (
    Candidate, Finding, ScanResult,
    Severity, Verdict, Confidence, is_actionable,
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


def test_format_report_shows_unverified_separately():
    candidate = Candidate(
        file_path="app.py", line_number=10,
        matched_line='TOKEN = "abc123secret"',
        pattern_name="Generic API Key", severity=Severity.MEDIUM,
        context_before=[], context_after=[],
    )
    finding = Finding(
        candidate=candidate, verdict=Verdict.LIKELY_SECRET,
        confidence=Confidence.LOW, reasoning="AI validation failed — marked as unverified",
    )
    result = ScanResult(files_scanned=5, candidates=[candidate], findings=[finding])
    output = format_report(result, verbose=False)
    assert "0 confirmed issues" in output
    assert "UNVERIFIED" in output
    assert "app.py" in output
