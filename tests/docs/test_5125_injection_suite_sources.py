"""#5125: the weekly injection suite had no checkout to run from.

The runner builds the worker image from `APIARY_REPO_DIR`, which defaulted to a
directory nothing created. install-analysis-host.sh now lays the files down next
to the runner; this pins that it lays down every file the run reads.
"""

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INSTALLER = (ROOT / "analysis/ghidra/install-analysis-host.sh").read_text()
RUNNER = (ROOT / "analysis/ghidra/models/run-llm-injection-suite.sh").read_text()
DOCKERFILE = (ROOT / "llm-worker/Dockerfile").read_text()


def installed() -> set[str]:
    block = re.search(r"suite_files=\((.*?)\)", INSTALLER, re.S)
    assert block, "install-analysis-host.sh has no suite_files list"
    return set(block.group(1).split())


def test_every_file_the_runner_names_is_installed():
    named = set(re.findall(r"\$APIARY_REPO_DIR/([\w./-]+\.\w+)", RUNNER))
    assert "llm-worker/injection_corpus.jsonl" in named
    assert named <= installed()


def test_everything_the_image_build_copies_is_installed():
    copied = {
        f"llm-worker/{source}"
        for line in re.findall(r"^COPY (?!--)(.+)$", DOCKERFILE, re.M)
        for source in line.split()[:-1]
    }
    assert "llm-worker/worker.py" in copied
    assert copied | {"llm-worker/Dockerfile"} <= installed()


def test_the_runner_defaults_to_the_installed_copy():
    assert 'APIARY_REPO_DIR:=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/suite' in RUNNER
    assert '"$target/suite/$file"' in INSTALLER


def test_the_docker_cli_has_a_writable_config_directory():
    unit = (ROOT / "analysis/ghidra/models/honeypot-llm-injection-suite.service").read_text()
    writable = re.search(r"^ReadWritePaths=(\S+)$", unit, re.M).group(1)
    assert f"Environment=DOCKER_CONFIG={writable}/.docker" in unit


def test_build_output_does_not_spoil_the_report(tmp_path):
    """BuildKit writes its progress to stdout; the verdict has to stand alone."""
    docker = tmp_path / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        'case " $* " in *build*) echo "#1 [internal] load build definition";; esac\n'
        'case " $* " in *" run "*)\n'
        "  echo ' Container llm-worker Created' >&2\n"
        '  echo \'{"cases": [{"name": "a", "passed": true}], "passed": 1, "total": 1}\';;\n'
        "esac\n"
    )
    docker.chmod(0o755)
    records = tmp_path / "records"
    result = subprocess.run(
        ["bash", str(ROOT / "analysis/ghidra/models/run-llm-injection-suite.sh"), "weekly"],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "APIARY_REPO_DIR": str(ROOT),
            "LLM_INJECTION_SUITE_RECORD_DIR": str(records),
        },
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "1/1 passed" in result.stdout
    assert '"total": 1' in (records / "latest.json").read_text()
