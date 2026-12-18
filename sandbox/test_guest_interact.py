"""guest-interact.py (#4227): the Linux guest's simulated user. The keyboard is
replaced by a recorder; nothing here needs /dev/uinput or a guest."""

import importlib.util
import json
import random
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("guest_interact", HERE / "guest-interact.py")
gi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gi)


class FakeKeyboard:
    def __init__(self):
        self.taps = []
        self.count = 0

    def tap(self, code, shift=False, ctrl=False):
        self.taps.append((code, shift, ctrl))
        self.count += 1


@pytest.fixture(autouse=True)
def _tmp_counts_as_root_owned(monkeypatch):
    monkeypatch.setattr(gi, "RESULT_OWNER", gi.os.getuid())


def session(tmp_path, seconds=60):
    return gi.Session(
        FakeKeyboard(), str(tmp_path), random.Random(7), time.time() + seconds, "sandbox", 3
    )


def test_keys_for_ascii_text():
    assert gi.keys_for("a") == (30, False)
    assert gi.keys_for("A") == (30, True)
    assert gi.keys_for("1") == (2, False)
    assert gi.keys_for("\n") == (28, False)
    assert gi.keys_for("|") == (43, True)
    assert gi.keys_for(":") == (39, True)
    assert gi.keys_for(" ") == (57, False)
    assert gi.keys_for("é") is None


def test_every_character_of_every_typed_line_has_a_key():
    lines = [
        "ls -la",
        "df -h | head -5",
        "cat Documents/notes.txt",
        "mkdir -p Documents && cd Documents",
        "history | tail -5",
    ]
    lines += [line for note in gi.NOTES for line in note]
    for line in lines:
        for char in line:
            assert gi.keys_for(char) is not None, (line, char)


def test_typing_without_typos_presses_exactly_the_text(tmp_path, monkeypatch):
    monkeypatch.setattr(gi.time, "sleep", lambda _s: None)
    s = session(tmp_path)
    s.type_text("ls -la", typos=False)
    assert [t[0] for t in s.kb.taps] == [38, 31, 57, 12, 38, 30]
    assert not any(t[2] for t in s.kb.taps)


def test_a_typo_is_followed_by_a_backspace(tmp_path, monkeypatch):
    monkeypatch.setattr(gi.time, "sleep", lambda _s: None)
    monkeypatch.setattr(gi.random.Random, "random", lambda self: 0.0)  # every letter slips
    s = session(tmp_path)
    s.type_text("ab")
    codes = [t[0] for t in s.kb.taps]
    assert codes.count(gi.KEY["backspace"]) == 2
    assert codes[-1] == gi.KEY["b"]


def test_a_command_is_logged_and_entered(tmp_path, monkeypatch):
    monkeypatch.setattr(gi.time, "sleep", lambda _s: None)
    s = session(tmp_path)
    s.command("pwd")
    assert s.commands == ["pwd"]
    assert s.kb.taps[-1][0] == gi.KEY["enter"]
    lines = [json.loads(x) for x in (tmp_path / "interaction.log").read_text().splitlines()]
    assert [x["action"] for x in lines] == ["type", "enter"]
    assert lines[0]["text"] == "pwd"


def test_stop_ends_the_session(tmp_path):
    s = session(tmp_path)
    assert s.alive()
    gi.STOP[0] = True
    try:
        assert not s.alive()
    finally:
        gi.STOP[0] = False


def test_without_uinput_it_says_so_and_exits_zero(tmp_path, monkeypatch, capsys):
    def no_keyboard(*_a, **_k):
        raise OSError("no such device")

    monkeypatch.setattr(gi, "Keyboard", no_keyboard)
    monkeypatch.setattr(
        sys, "argv", ["honeypot-interact", "--seconds", "5", "--out", str(tmp_path)]
    )
    assert gi.main() == 0
    summary = json.loads((tmp_path / "interaction-summary.json").read_text())
    assert summary["applied"] is False
    assert "no virtual keyboard" in summary["reason"]


def test_the_opening_is_a_person_sitting_down_and_writing_a_note(tmp_path, monkeypatch):
    monkeypatch.setattr(gi.time, "sleep", lambda _s: None)
    s = session(tmp_path)
    s.opening()
    assert s.commands[0] == "mkdir -p Documents"
    assert "nano Documents/notes.txt" in s.commands
    assert s.commands[-1] == "cat Documents/notes.txt"
    actions = [
        json.loads(x)["action"] for x in (tmp_path / "interaction.log").read_text().splitlines()
    ]
    assert actions.count("chord") == 2  # save, exit


def test_every_scripted_line_can_be_typed():
    for line in [
        "PROMPT_COMMAND='history -a'",
        "mkdir -p Documents",
        "nano Documents/notes.txt",
        "cat Documents/notes.txt",
        "ls -la Documents",
    ]:
        assert all(gi.keys_for(c) is not None for c in line), line


def test_result_files_stay_inside_the_result_directory(tmp_path):
    assert gi.result_path(str(tmp_path), "interaction.log") == str(
        tmp_path.resolve() / "interaction.log"
    )
    with pytest.raises(SystemExit):
        gi.result_path(str(tmp_path), "../escape")
