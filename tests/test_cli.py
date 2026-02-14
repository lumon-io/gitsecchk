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
    # Use a realistic-looking key without example markers so pre-classify won't catch it
    fake_key = "AKIA" + "3B7M" + "X9QR" + "2NJ8" + "P5KW"
    (tmp_path / "config.py").write_text(f'AWS_KEY = "{fake_key}"\n')
    runner = CliRunner()
    result = runner.invoke(main, [str(tmp_path)])
    assert result.exit_code != 0


def test_cli_provider_flag():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert "--provider" in result.output


def test_cli_verbose_flag():
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert "--verbose" in result.output
