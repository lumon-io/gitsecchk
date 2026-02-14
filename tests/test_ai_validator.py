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
    pre_classify,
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


def test_pre_classify_known_aws_example():
    c = _make_candidate(
        matched='API_KEY = "AKIAIOSFODNN7EXAMPLE"',
        pattern="AWS Access Key ID",
    )
    finding = pre_classify(c)
    assert finding is not None
    assert finding.verdict == Verdict.TEST_DATA


def test_pre_classify_example_marker():
    c = _make_candidate(matched='url = "https://example.com/api"', pattern="Generic API Key")
    finding = pre_classify(c)
    assert finding is not None
    assert finding.verdict == Verdict.TEST_DATA


def test_pre_classify_assert_statement():
    c = _make_candidate(
        matched='    assert aws.regex.search("AKIA1234567890ABCDEF")',
        pattern="AWS Access Key ID",
    )
    finding = pre_classify(c)
    assert finding is not None
    assert finding.verdict == Verdict.TEST_DATA


def test_pre_classify_localhost_db_url():
    c = _make_candidate(
        matched='DB = "postgres://admin:pass@localhost/mydb"',
        pattern="Database Connection URL",
    )
    finding = pre_classify(c)
    assert finding is not None
    assert finding.verdict == Verdict.TEST_DATA


def test_pre_classify_private_key_header_without_body():
    c = _make_candidate(
        matched='assert pk.regex.search("-----BEGIN RSA PRIVATE KEY-----")',
        pattern="Private Key Header",
    )
    finding = pre_classify(c)
    assert finding is not None
    assert finding.verdict == Verdict.TEST_DATA


def test_pre_classify_returns_none_for_real_secret():
    c = _make_candidate(
        file_path="config/production.py",
        matched='API_KEY = "sk-proj-a8Xj2kL9mN4pQ7rS"',
        pattern="Generic API Key Assignment",
    )
    finding = pre_classify(c)
    assert finding is None


def test_build_prompt_includes_test_file_hint():
    c = _make_candidate(file_path="tests/test_scanner.py")
    prompt = build_prompt([c])
    assert "[TEST FILE]" in prompt


def test_build_prompt_includes_doc_file_hint():
    c = _make_candidate(file_path="docs/plans/implementation.md")
    prompt = build_prompt([c])
    assert "[DOCUMENTATION FILE]" in prompt


def test_build_prompt_no_hint_for_production_file():
    c = _make_candidate(file_path="config/settings.py")
    prompt = build_prompt([c])
    assert "config/settings.py [TEST FILE]" not in prompt
    assert "config/settings.py [DOCUMENTATION FILE]" not in prompt


def test_validate_candidates_skips_ai_for_test_data(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    candidates = [
        _make_candidate(matched='assert key == "AKIAIOSFODNN7EXAMPLE"', pattern="AWS Access Key ID"),
        _make_candidate(file_path="app.py", matched='KEY = "real-looking-secret-value"', pattern="Generic API Key"),
    ]
    mock_response = json.dumps([
        {"index": 0, "verdict": "confirmed_secret", "confidence": "high", "reasoning": "Real"}
    ])
    with patch.object(ClaudeValidator, "_call_api", return_value=mock_response) as mock_api:
        findings = validate_candidates(candidates, provider="claude")
    # Only 1 candidate should have been sent to AI (the non-example one)
    mock_api.assert_called_once()
    assert len(findings) == 2
    test_data_findings = [f for f in findings if f.verdict == Verdict.TEST_DATA]
    assert len(test_data_findings) == 1
