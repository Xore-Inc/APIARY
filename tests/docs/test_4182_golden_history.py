"""#4182: golden-history.py writes the install date and one USB drive into a Windows golden
image's registry. The merge is offline (virt-win-reg), which will not create a key whose parent
is missing, so every parent must be in the file, and the dates must be in an order a real
machine could have."""

import importlib.util
import pathlib
import re

PACKER = pathlib.Path(__file__).resolve().parents[2] / "sandbox" / "windows" / "packer"
spec = importlib.util.spec_from_file_location("golden_history", PACKER / "golden-history.py")
gh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gh)

BUILD = 1_796_000_000


def _sections(text):
    return [line[1:-1] for line in text.split("\r\n") if line.startswith("[")]


def test_every_key_has_its_parents_before_it():
    seen = set()
    for path in _sections(gh.render(BUILD, "a")):
        if path.startswith(gh.ENUM + "\\"):
            parent = path.rsplit("\\", 1)[0]
            assert parent == gh.ENUM or parent in seen, path
        seen.add(path)


def test_the_install_date_is_older_than_the_build_by_the_age():
    text = gh.render(BUILD, "a", 60)
    date = int(re.search(r'"InstallDate"=dword:([0-9a-f]{8})', text).group(1), 16)
    assert BUILD - 61 * 86400 <= date <= BUILD - 60 * 86400
    time = re.search(r'"InstallTime"=hex\(b\):((?:[0-9a-f]{2},){7}[0-9a-f]{2})\r', text).group(1)
    filetime = int.from_bytes(bytes.fromhex(time.replace(",", "")), "little")
    assert filetime // 10_000_000 - gh.EPOCH_DIFF == date


def test_the_drive_was_plugged_in_between_the_install_and_the_build():
    text = gh.render(BUILD, "b", 60)
    date = int(re.search(r'"InstallDate"=dword:([0-9a-f]{8})', text).group(1), 16)
    stamps = re.findall(r"@=hex\(10\):((?:[0-9a-f]{2},){7}[0-9a-f]{2})\r", text)
    assert stamps
    for raw in stamps:
        unix = (
            int.from_bytes(bytes.fromhex(raw.replace(",", "")), "little") // 10_000_000
            - gh.EPOCH_DIFF
        )
        assert date < unix < BUILD


def test_the_same_seed_gives_the_same_file_and_another_seed_another_drive():
    assert gh.render(BUILD, "a") == gh.render(BUILD, "a")
    assert len({gh.render(BUILD, str(n)) for n in range(8)}) == 8


def test_the_default_age_is_five_to_fourteen_weeks():
    assert all(35 <= gh.age_days(str(n)) <= 98 for n in range(200))
