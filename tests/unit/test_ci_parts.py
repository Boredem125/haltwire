"""The test workflow runs the suite in parts. No test file may fall between them."""
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/part.py"
JOBS = yaml.safe_load((ROOT / ".github/workflows/tests.yml").read_text(encoding="utf-8"))["jobs"]


def part(which, names, code=0):
    done = subprocess.run([sys.executable, str(SCRIPT), which], input="".join(n + "\n" for n in names).encode(),
                          capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    assert done.returncode == code, done.stderr
    assert b"\r" not in done.stdout  # the names go through $(cat ...)
    return done.stdout.decode().split()


@pytest.mark.parametrize("count", [1, 2, 3, 7])
def test_every_file_is_in_exactly_one_part(count):
    names = [f"tests/unit/test_{n}.py" for n in range(20)]
    parts = [part(f"{n}/{count}", names) for n in range(1, count + 1)]
    assert sorted(sum(parts, [])) == sorted(names)
    assert max(map(len, parts)) - min(map(len, parts)) <= 1


@pytest.mark.parametrize("which", ["0/3", "4/3", "1", "a/3"])
def test_a_wrong_part_stops_the_job(which):
    assert part(which, ["tests/unit/test_a.py"], code=1) == []


def test_an_empty_part_stops_the_job():
    """pytest without file names would run everything, or nothing."""
    assert part("2/2", ["tests/unit/test_a.py"], code=1) == []


@pytest.mark.parametrize("job", sorted(JOBS))
def test_the_workflow_starts_every_part_on_every_system(job):
    matrix = JOBS[job]["strategy"]["matrix"]
    assert set(matrix["os"]) == {"windows-latest", "ubuntu-latest", "macos-latest"} and "exclude" not in matrix
    text = "\n".join(step.get("run", "") for step in JOBS[job]["steps"])
    counts = re.findall(r"part\.py \$\{\{ matrix\.part \}\}/(\d+)", text)
    assert len(counts) == 1 and matrix["part"] == list(range(1, int(counts[0]) + 1))


def test_the_full_job_lists_every_file_pytest_would_find():
    run = next(s["run"] for s in JOBS["pytest"]["steps"] if "part.py" in s.get("run", ""))
    pattern, = re.findall(r"git ls-files '([^']+)'", run)
    listed = set(subprocess.run(["git", "ls-files", pattern], cwd=ROOT, capture_output=True, text=True,
                                check=True).stdout.split())
    tracked = subprocess.run(["git", "ls-files", "tests"], cwd=ROOT, capture_output=True, text=True,
                             check=True).stdout.split()
    assert listed == {p for p in tracked if re.search(r"/(test_[^/]*|[^/]*_test)\.py$", p)}
