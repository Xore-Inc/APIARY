"""#5542: both Zeek build files are called Containerfile, and both are still compared."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("parity", ROOT / "scripts/check-zeek-pin-parity.py")
parity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parity)

BASE = f"zeek/zeek:8@sha256:{'a' * 64}"
ONE, TWO = "1" * 40, "2" * 40
A, B = "zeek/Containerfile", "zeek-lab/Containerfile"


def recipe(base: str = BASE, plugins: tuple = (("x/hassh", ONE), ("x/ja3", ONE))) -> str:
    lines = [f"FROM {base}"]
    lines += [f"RUN zkg install --force --version {sha} {source}" for source, sha in plugins]
    return "\n".join(lines) + "\n"


def run(monkeypatch, tmp_path: Path, first: str, second: str) -> int:
    files = []
    for name, text in ((A, first), (B, second)):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        files.append(path)
    monkeypatch.setattr(parity, "ROOT", tmp_path)
    monkeypatch.setattr(parity, "FILES", files)
    return parity.main()


@pytest.mark.parametrize(
    "other",
    [
        recipe(base=f"zeek/zeek:8@sha256:{'b' * 64}"),
        recipe(plugins=(("x/hassh", ONE),)),
        recipe(plugins=(("x/hassh", ONE), ("x/ja3", TWO))),
    ],
    ids=["base image", "plugin missing", "plugin version"],
)
def test_a_difference_fails_and_names_both_files(monkeypatch, tmp_path, capsys, other):
    assert run(monkeypatch, tmp_path, recipe(), other) == 1
    said = capsys.readouterr().err
    assert A in said and B in said


def test_the_same_content_in_another_order_passes(monkeypatch, tmp_path, capsys):
    swapped = recipe(plugins=(("x/ja3", ONE), ("x/hassh", ONE)))
    assert run(monkeypatch, tmp_path, recipe(), swapped) == 0
    assert f"{A} and {B}" in capsys.readouterr().out


def test_one_file_twice_is_refused(monkeypatch, tmp_path, capsys):
    path = tmp_path / "Containerfile"
    path.write_text(recipe())
    monkeypatch.setattr(parity, "ROOT", tmp_path)
    monkeypatch.setattr(parity, "FILES", [path, tmp_path / "." / "Containerfile"])
    assert parity.main() == 1
    assert "two different files" in capsys.readouterr().err
