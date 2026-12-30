"""Worker boundary checks against real Docker. Build the image first: see examples/worker.Dockerfile."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from test_remediate import git, remediate, result

IMAGE = "remediation-worker:uv"
PILOT = Path(__file__).parent / "fixtures/pilot"
KEEP = {"pyproject.toml", "uv.lock"}

if not shutil.which("docker") or subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode:
    pytest.skip(f"needs Docker and the {IMAGE} image", allow_module_level=True)


@pytest.fixture
def run(tmp_path):
    repo, out = tmp_path / "repo", tmp_path / "out"
    shutil.copytree(PILOT, repo, ignore=shutil.ignore_patterns("__pycache__"))
    out.mkdir()
    (out / "canary").write_text("state")
    (repo / ".gitignore").write_text(".env\n__pycache__/\n")
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "t")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    (repo / ".env").write_text("SECRET=1")
    return remediate.Run(repo, out, IMAGE)


def test_worker_cannot_reach_host(run, monkeypatch):
    monkeypatch.setenv("CANARY_TOKEN", "leaked")
    outside = [Path.home(), run.root, run.out / "canary", "/var/run/docker.sock", ".git", ".env"]
    script = f"""
set -e
test -f uv.lock                                  # the copy is there, so the denials below mean something
for p in {" ".join(f"'{p}'" for p in outside)}; do if test -e "$p"; then echo "visible: $p"; exit 1; fi; done
if env | grep -q CANARY; then exit 2; fi
test "$(id -u)" != 0
grep -q '^CapEff:[[:space:]]*0*$' /proc/self/status
grep -q '^CapBnd:[[:space:]]*0*$' /proc/self/status
grep -q '^NoNewPrivs:[[:space:]]*1' /proc/self/status
test "$(cat /sys/fs/cgroup/memory.max)" = {4 * 1024**3}
test "$(cat /sys/fs/cgroup/pids.max)" = 1024
test "$(cat /sys/fs/cgroup/cpu.max)" = "200000 100000"
echo tampered > uv.lock
"""
    code = run("probe", script, shell=True)
    assert code == 0, (run.out / "probe.log").read_text()
    assert git(run.root, "status", "--porcelain") == ""


def test_escaped_child_dies_with_worker(run):
    assert run("child", "setsid sleep 300 >/dev/null 2>&1 & sleep 1", shell=True) == 0
    assert subprocess.check_output(["docker", "ps", "-q", "--filter", f"ancestor={IMAGE}"], text=True) == ""


def test_only_allowed_files_come_back(run):
    script = "echo '# new' >> pyproject.toml; mkdir -p .git/hooks; echo evil > .git/hooks/pre-commit; echo x > extra.txt"
    assert run("fix", script, shell=True, keep=KEEP) == 0
    assert git(run.root, "status", "--porcelain").split() == ["M", "pyproject.toml"]
    assert not (run.root / ".git/hooks/pre-commit").exists()


@pytest.mark.parametrize("script", [
    "echo x >> src/pilot/__init__.py",
    "ln -sf /etc/passwd uv.lock",
    "rm uv.lock; mkfifo uv.lock",
    "rm uv.lock",
    "mv src moved; ln -s moved src",
])
def test_unsafe_result_escalates(run, script):
    with pytest.raises(remediate.Stop) as stop:
        run("fix", script, shell=True, keep=KEEP)
    assert (stop.value.code, stop.value.reason) == (1, "out-of-scope-change")
    assert git(run.root, "status", "--porcelain") == ""


def test_missing_image_cannot_start(run):
    assert remediate.main(["fix", "--repo", str(run.root), "--out", str(run.out), "--package", "urllib3", "--advisory", "x",
                           "--version", "2.8.0", "--check", "true", "--image", "remediation-worker:absent"]) == 2


def test_real_fix_and_verify(run, monkeypatch, tmp_path):
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "pre-commit").write_text(f"#!/bin/sh\ntouch '{tmp_path}/hook-ran'\n")
    (hooks / "pre-commit").chmod(0o755)
    git(run.root, "config", "core.hooksPath", str(hooks))
    git_docker_only = tmp_path / "bin"  # proves no fix, scan or check tool is taken from the host
    git_docker_only.mkdir()
    for tool in ("git", "docker"):
        (git_docker_only / tool).symlink_to(shutil.which(tool))
    monkeypatch.setenv("PATH", f"{git_docker_only}{os.pathsep}/usr/bin{os.pathsep}/bin")

    check = "uv sync --locked --no-install-project && PYTHONPATH=src .venv/bin/python -m unittest discover -s tests"
    where = ["--repo", str(run.root), "--out", str(run.out)]
    assert remediate.main(["fix", *where, "--package", "urllib3", "--advisory", "GHSA-g4mx-q9vg-27p4", "--version", "2.8.0",
                           "--check", check, "--image", IMAGE]) == 0
    state = result(run.out)
    assert (state["status"], state["changed_files"]) == ("fixed", ["uv.lock"])
    assert state["image"].startswith("sha256:")
    assert "Ran 1 test" in (run.out / "candidate-1-check.log").read_text()
    assert remediate.main(["verify", *where]) == 0  # no host uv or osv-scanner on PATH: verify used the same image
    assert not (tmp_path / "hook-ran").exists()
    assert not (run.root / ".venv").exists()
