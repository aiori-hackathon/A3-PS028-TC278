"""tls.sh verify's "cannot be committed" checks when data/generated is a symlink (as in a worktree).

git check-ignore refuses a path beyond a symlink, so the check proves two things instead:
(a) the checkout ignores the symlink itself, and (b) the symlink's real target is ignored by the git
repository that contains it (or lies outside any repository). No private key may be tracked in either.

Each test builds a throwaway "worktree" (a git repo holding a copy of tls.sh) and a "main checkout"
(another git repo holding the real data/generated) under tmp_path. HL_TLS_NSS=0 skips the NSS store.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(shutil.which("openssl") is None or shutil.which("git") is None,
                                reason="needs openssl and git")


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True)


def _layout(tmp_path: Path, worktree_ignores: bool = True, main_ignores: bool = True,
            target_in_repo: bool = True) -> tuple[Path, Path]:
    wt, main = tmp_path / "wt", tmp_path / "main"
    (wt / "src" / "lab").mkdir(parents=True)
    shutil.copy(REPO / "src" / "lab" / "tls.sh", wt / "src" / "lab" / "tls.sh")
    _git(wt.parent, "init", "-q", str(wt))
    (wt / ".gitignore").write_text("/data/generated\n" if worktree_ignores else "*.pyc\n")
    (main / "data" / "generated").mkdir(parents=True)
    if target_in_repo:
        _git(tmp_path, "init", "-q", str(main))
        (main / ".gitignore").write_text("data/generated/\n" if main_ignores else "*.pyc\n")
    (wt / "data").mkdir()
    (wt / "data" / "generated").symlink_to(main / "data" / "generated")
    return wt, main


def _tls(wt: Path, cmd: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "LD_LIBRARY_PATH")}
    env.update(HL_TLS_NSS="0", HL_TLS_DIR=str(wt / "data" / "generated" / "tls"))
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"):
        env.pop(k, None)
    return subprocess.run([str(wt / "src" / "lab" / "tls.sh"), cmd], capture_output=True, text=True, env=env)


def test_symlinked_generated_dir_passes_when_both_sides_ignore_it(tmp_path):
    wt, main = _layout(tmp_path)
    out = _tls(wt, "setup")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "PASS symlink data/generated is gitignored in" in out.stdout
    assert f"PASS symlink target {main / 'data' / 'generated' / 'tls'} is gitignored in {main}" in out.stdout
    assert f"PASS no private key in any tracked file ({main})" in out.stdout
    assert "beyond a symbolic link" not in out.stdout + out.stderr


def test_worktree_not_ignoring_the_symlink_fails(tmp_path):
    wt, _ = _layout(tmp_path, worktree_ignores=False)
    out = _tls(wt, "setup")
    assert out.returncode == 1
    assert "FAIL symlink data/generated is not gitignored" in out.stdout


def test_target_not_ignored_in_its_own_repository_fails(tmp_path):
    wt, main = _layout(tmp_path, main_ignores=False)
    out = _tls(wt, "setup")
    assert out.returncode == 1
    assert f"is not gitignored in {main}" in out.stdout


def test_target_outside_any_repository_passes(tmp_path):
    wt, _ = _layout(tmp_path, target_in_repo=False)
    out = _tls(wt, "setup")
    assert out.returncode == 0, out.stdout + out.stderr
    assert "is outside any git repository" in out.stdout


def test_private_key_tracked_in_the_owning_repository_fails(tmp_path):
    wt, main = _layout(tmp_path)
    assert _tls(wt, "setup").returncode == 0
    # A throwaway key generated now, inside tmp_path: no key text or marker is in this source file.
    subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                    "-out", str(main / "leak.pem")], check=True, capture_output=True)
    _git(main, "add", "leak.pem")
    out = _tls(wt, "verify")
    assert out.returncode == 1
    assert f"FAIL a tracked file in git ({main}) contains a private key: leak.pem" in out.stdout


def test_no_symlink_keeps_the_original_check(tmp_path):
    wt = tmp_path / "wt"
    (wt / "src" / "lab").mkdir(parents=True)
    shutil.copy(REPO / "src" / "lab" / "tls.sh", wt / "src" / "lab" / "tls.sh")
    _git(tmp_path, "init", "-q", str(wt))
    (wt / ".gitignore").write_text("data/generated/\n")
    out = _tls(wt, "setup")
    assert out.returncode == 0, out.stdout + out.stderr
    assert f"PASS {wt / 'data' / 'generated' / 'tls'} is gitignored" in out.stdout
    (wt / ".gitignore").write_text("*.pyc\n")
    out = _tls(wt, "verify")
    assert out.returncode == 1 and "is not gitignored" in out.stdout
