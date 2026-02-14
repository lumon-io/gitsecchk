from gitsecchk.models import SecretPattern, Candidate, Finding, ScanResult, Severity, Verdict, Confidence, is_actionable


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


def test_issue_count_excludes_low_confidence_likely_secret():
    candidate = Candidate(
        file_path="a.py", line_number=1, matched_line="x",
        pattern_name="test", severity=Severity.HIGH,
        context_before=[], context_after=[],
    )
    unverified = Finding(candidate=candidate, verdict=Verdict.LIKELY_SECRET,
                         confidence=Confidence.LOW, reasoning="AI validation failed")
    confirmed = Finding(candidate=candidate, verdict=Verdict.CONFIRMED_SECRET,
                        confidence=Confidence.HIGH, reasoning="Real")
    result = ScanResult(files_scanned=10, candidates=[candidate], findings=[unverified, confirmed])
    assert result.issue_count == 1
    assert is_actionable(confirmed)
    assert not is_actionable(unverified)


def test_is_actionable_likely_secret_medium_confidence():
    candidate = Candidate(
        file_path="a.py", line_number=1, matched_line="x",
        pattern_name="test", severity=Severity.HIGH,
        context_before=[], context_after=[],
    )
    finding = Finding(candidate=candidate, verdict=Verdict.LIKELY_SECRET,
                      confidence=Confidence.MEDIUM, reasoning="Probably real")
    assert is_actionable(finding)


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
