"""The canarytokens image runs as 65534 and keeps Python readable for it (#5272)."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "arcane/home/honeypot-canarytokens/canarytokens/Dockerfile").read_text()


def test_the_image_keeps_python_readable_and_sets_the_user():
    install_dir = re.search(r"^ENV UV_PYTHON_INSTALL_DIR=(\S+)$", DOCKERFILE, re.M)
    assert install_dir and not install_dir.group(1).startswith("/root")
    assert DOCKERFILE.index(install_dir.group(0)) < DOCKERFILE.index("uv sync --no-default-groups")
    assert re.findall(r"^USER (\S+)$", DOCKERFILE, re.M)[-1] == "65534:65534"
