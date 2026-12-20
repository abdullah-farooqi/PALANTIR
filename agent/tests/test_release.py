import os
import re
import subprocess
import sys
from pathlib import Path

AGENT = Path(__file__).resolve().parents[1]


def test_every_collector_dependency_is_pinned_to_one_version():
    lines = [line.split("#")[0].strip() for line in (AGENT / "requirements.txt").read_text().splitlines()]
    requirements = [line for line in lines if line]

    assert requirements and all(re.fullmatch(r'[A-Za-z0-9_.-]+==[0-9][A-Za-z0-9.]*(; python_version < "[0-9.]+")?', line) for line in requirements)


def test_the_collector_reports_the_version_it_was_built_as():
    output = subprocess.run(
        [sys.executable, "-c", "import agent_config; print(agent_config.APP_VERSION)"],
        cwd=AGENT, capture_output=True, text=True, check=True, env={**os.environ, "APP_VERSION": "v1.0.0-3-gabc1234"},
    ).stdout

    assert output.strip() == "v1.0.0-3-gabc1234"


def test_the_image_takes_its_version_from_the_build():
    dockerfile = (AGENT / "Dockerfile").read_text()
    final_stage = dockerfile[dockerfile.rindex("FROM "):]

    assert "ARG APP_VERSION" in final_stage and "APP_VERSION=${APP_VERSION}" in final_stage
