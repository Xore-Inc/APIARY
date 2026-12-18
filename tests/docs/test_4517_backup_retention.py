#!/usr/bin/env python3
"""#4517: essentials pruning keeps the newest 30 and the first archive of each month."""

import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
LIB = ROOT / "scripts/lib/backup-retention.sh"


def _name(stamp):
    return f"apiary-essentials-{stamp}.tar.gz.gpg"


def _prune(names, keep_newest=30, keep_months=12):
    script = f'. "{LIB}"; backup_retention_prune_list {keep_newest} {keep_months}'
    out = subprocess.run(
        ["bash", "-c", script],
        input="\n".join(names) + "\n",
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line for line in out.splitlines() if line]


def _daily(start_month, days_per_month, months):
    names = []
    year, month = start_month
    for _ in range(months):
        for day in range(1, days_per_month + 1):
            names.append(_name(f"{year}{month:02d}{day:02d}T231000Z"))
        month += 1
        if month > 12:
            year, month = year + 1, 1
    return names


def test_fewer_than_the_limit_deletes_nothing():
    assert _prune(_daily((2026, 11), 10, 2)) == []


def test_newest_30_survive_and_the_rest_go_except_monthly_keepers():
    names = _daily((2026, 1), 28, 12)  # 336 archives, Jan..Dec 2026
    doomed = _prune(names)
    kept = [n for n in names if n not in doomed]
    assert set(names[-30:]) <= set(kept)
    firsts = {_name(f"2026{m:02d}01T231000Z") for m in range(1, 13)}
    assert firsts <= set(kept)
    assert len(kept) == 30 + len(firsts - set(names[-30:]))


def test_monthly_keepers_older_than_12_months_are_pruned():
    names = _daily((2025, 6), 5, 20)  # Jun 2025 .. Jan 2027
    doomed = _prune(names)
    assert _name("20250601T231000Z") in doomed  # 19 months before the newest
    assert _name("20260201T231000Z") not in doomed  # 11 months before the newest
    assert _name("20260101T231000Z") in doomed  # 12 months before: outside the window


def test_first_archive_present_of_a_month_is_the_keeper():
    names = [
        _name("20261119T231045Z"),
        _name("20261120T141142Z"),
        _name("20261201T113144Z"),
        _name("20261202T000000Z"),
        _name("20261203T000000Z"),
    ]
    doomed = _prune(names, keep_newest=2)
    assert doomed == [_name("20261120T141142Z")]


def test_input_order_and_directories_do_not_matter_and_other_files_are_ignored():
    names = [f"/mnt/x/{n}" for n in reversed(_daily((2026, 11), 3, 3))]
    names += [
        "/mnt/x/RESTORE-README.txt",
        "/mnt/x/sandbox-20261211T210422Z",
        _name("20261101T000000Z") + ".sha256",
    ]
    doomed = _prune(names, keep_newest=2)
    assert all(d.startswith("/mnt/x/apiary-essentials-") and d.endswith(".gpg") for d in doomed)
    assert "/mnt/x/" + _name("20261101T231000Z") not in doomed  # first of November
    assert "/mnt/x/" + _name("20261102T231000Z") in doomed


def test_empty_input_prints_nothing():
    assert _prune([]) == []


def test_the_script_uses_the_rule_and_the_installer_ships_it():
    script = (ROOT / "scripts/backup-essentials.sh").read_text()
    assert "backup_retention_prune_list" in script
    assert "tail -n +$((RETENTION + 1))" not in script
    installer = (ROOT / "scripts/install-backup-essentials.sh").read_text()
    assert "lib/backup-retention.sh" in installer


def test_the_vps_installer_restores_from_the_usb_archive_not_a_staged_folder():
    installer = (ROOT / "scripts/install-vps.sh").read_text()
    assert "vps-restore-from-usb.sh" in installer
    assert "BACKUP_HOST_PATH}/vps" not in installer
    assert "BACKUP_HOST BACKUP_HOST_USER BACKUP_HOST_KEY BACKUP_HOST_PATH" not in installer
    helper = (ROOT / "scripts/vps-restore-from-usb.sh").read_text()
    assert "sha256sum -c" in helper
    assert "--passphrase-file" in helper
    assert "--dry-run" in helper
