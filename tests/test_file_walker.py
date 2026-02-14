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
    assert not should_skip_file(Path("config.lock"))


def test_should_skip_large_files(tmp_path):
    large_file = tmp_path / "big.py"
    large_file.write_text("x" * (1024 * 1024 + 1))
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
