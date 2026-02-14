"""End-to-end integration test using mocked AI responses."""

import json
from unittest.mock import patch

from click.testing import CliRunner

from gitsecchk.cli import main
from gitsecchk.ai_validator import ClaudeValidator


def test_full_scan_with_mocked_ai(tmp_path, monkeypatch):
    """Full pipeline: files -> regex -> AI (mocked) -> report."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-for-testing")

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
