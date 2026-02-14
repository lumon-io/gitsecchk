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
