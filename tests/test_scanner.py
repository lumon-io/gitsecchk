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
    assert isinstance(candidates, list)


def test_scan_files_aggregates(tmp_path):
    (tmp_path / "a.py").write_text('k = "AKIAIOSFODNN7EXAMPLE"\n')
    (tmp_path / "b.py").write_text('t = "ghp_ABCDEFghijklmnop1234567890abcdefgh"\n')
    (tmp_path / "c.py").write_text("clean = True\n")

    files = [str(tmp_path / "a.py"), str(tmp_path / "b.py"), str(tmp_path / "c.py")]
    candidates = scan_files(files)
    assert len(candidates) >= 2
