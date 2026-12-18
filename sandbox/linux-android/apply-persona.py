#!/usr/bin/env python3
"""apply-persona.py: write an Android persona (generate_persona.py --os android14)
into a booted, rooted (adb root) emulator over adb (#4182). Called by
android-guest.sh build; the emulator has no network while this runs.

    apply-persona.py --persona persona.json --media DIR --adb PATH --runner "PREFIX..."

One shell script is generated on the host (every value quoted with shlex),
pushed to /data/local/tmp, run with the device's own `content`, `settings`,
`cmd wifi` and `touch`, and deleted. Contacts, SMS, the call log and the
calendar go through their content providers, so the apps show them as their
own; the media files are pushed with their persona dates.
"""

import argparse
import json
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

q = shlex.quote


def ms(stamp: str) -> int:
    return int(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() * 1000)


def script(p: dict) -> str:
    lines = [
        "#!/system/bin/sh",
        "set -u",
        "ok=0; fail=0",
        'step() { if "$@" >/dev/null 2>&1; then ok=$((ok+1)); else fail=$((fail+1)); echo "FAIL $*" >&2; fi; }',
    ]
    tz = p.get("timezone", "America/New_York")
    lines += [
        f"step settings put global device_name {q(p['device_name'])}",
        f"step settings put secure bluetooth_name {q(p['device_name'])}",
        f"step setprop persist.sys.timezone {q(tz)}",
        "step settings put system screen_off_timeout 600000",
        "step settings put global auto_time 1",
        "step settings put secure user_setup_complete 1",
        "step settings put global device_provisioned 1",
    ]
    for c in p["contacts"]:
        lines.append(
            "content insert --uri content://com.android.contacts/raw_contacts --bind account_type:n: --bind account_name:n: >/dev/null 2>&1"
        )
        lines.append(
            "rid=$(content query --uri content://com.android.contacts/raw_contacts --projection _id --sort '_id DESC' 2>/dev/null | head -1 | sed -n 's/.*_id=\\([0-9]*\\).*/\\1/p')"
        )
        lines.append(
            f"step content insert --uri content://com.android.contacts/data --bind raw_contact_id:i:$rid --bind mimetype:s:vnd.android.cursor.item/name --bind data1:s:{q(c['name'])}"
        )
        lines.append(
            f"step content insert --uri content://com.android.contacts/data --bind raw_contact_id:i:$rid --bind mimetype:s:vnd.android.cursor.item/phone_v2 --bind data1:s:{q(c['phone'])} --bind data2:i:2"
        )
        if c.get("email"):
            lines.append(
                f"step content insert --uri content://com.android.contacts/data --bind raw_contact_id:i:$rid --bind mimetype:s:vnd.android.cursor.item/email_v2 --bind data1:s:{q(c['email'])} --bind data2:i:1"
            )
    # The SMS provider silently drops writes from anything but the default SMS app
    # unless the caller holds WRITE_SMS in AppOps: the shell gets it for the inserts
    # (run as the shell user) and loses it afterwards.
    lines.append("step appops set com.android.shell WRITE_SMS allow")
    for m in p["sms"]:
        kind = 1 if m["type"] == "inbox" else 2
        cmd = (
            f"content insert --uri content://sms --bind address:s:{q(m['address'])} --bind body:s:{q(m['body'])} "
            f"--bind date:l:{ms(m['date'])} --bind date_sent:l:{ms(m['date'])} --bind type:i:{kind} --bind read:i:1 --bind seen:i:1"
        )
        lines.append(f"step su shell sh -c {q(cmd)}")  # toybox su has no -c; it execs its arguments
    lines.append("step appops set com.android.shell WRITE_SMS default")
    kinds = {"incoming": 1, "outgoing": 2, "missed": 3}
    for c in p["calls"]:
        lines.append(
            f"step content insert --uri content://call_log/calls --bind number:s:{q(c['number'])} --bind name:s:{q(c['name'])} "
            f"--bind date:l:{ms(c['date'])} --bind duration:l:{c['duration'] if c['type'] != 'missed' else 0} --bind type:i:{kinds[c['type']]} --bind new:i:0"
        )
    owner = p["user"]["email"]
    cal_uri = q(
        f"content://com.android.calendar/calendars?caller_is_syncadapter=true&account_name={owner}&account_type=LOCAL"
    )
    lines.append(
        f"step content insert --uri {cal_uri} --bind account_name:s:{q(owner)} --bind account_type:s:LOCAL --bind name:s:Personal "
        f"--bind calendar_displayName:s:Personal --bind calendar_access_level:i:700 --bind ownerAccount:s:{q(owner)} --bind visible:i:1 --bind sync_events:i:1 --bind calendar_color:i:-14069085"
    )
    lines.append(
        "cid=$(content query --uri content://com.android.calendar/calendars --projection _id 2>/dev/null | tail -1 | sed -n 's/.*_id=\\([0-9]*\\).*/\\1/p')"
    )
    for e in p["calendar"]:
        start = ms(e["start"])
        lines.append(
            f'[ -n "$cid" ] && step content insert --uri content://com.android.calendar/events --bind calendar_id:i:$cid --bind title:s:{q(e["title"])} '
            f"--bind dtstart:l:{start} --bind dtend:l:{start + e['minutes'] * 60000} --bind eventTimezone:s:{q(tz)}"
        )
    # saved networks by name only (open): no passphrase, real or fake, is stored
    for ssid in p.get("wifi_ssids", []):
        lines.append(f"step cmd wifi add-network {q(ssid)} open")
    for f in p.get("media", []):
        stamp = datetime.fromisoformat(f["modified"].replace("Z", "+00:00")).strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        lines.append(f"step touch -m -d {q(stamp)} {q('/sdcard/' + f['path'])}")
    lines.append('echo "persona: $ok ok, $fail failed"')
    lines.append(
        'echo "rows: contacts=$(content query --uri content://com.android.contacts/raw_contacts --projection _id 2>/dev/null | grep -c Row)'
        " sms=$(content query --uri content://sms --projection _id 2>/dev/null | grep -c Row)"
        " calls=$(content query --uri content://call_log/calls --projection _id 2>/dev/null | grep -c Row)"
        ' events=$(content query --uri content://com.android.calendar/events --projection _id 2>/dev/null | grep -c Row)"'
    )
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--persona", required=True, type=Path)
    ap.add_argument("--media", required=True, type=Path)
    ap.add_argument("--adb", required=True)
    ap.add_argument(
        "--runner", default="", help="command prefix the adb binary runs under (netns, user)"
    )
    args = ap.parse_args(argv)
    persona = json.loads(args.persona.read_text(encoding="utf-8"))
    prefix = shlex.split(args.runner)

    def adb(*a, check=True):
        return subprocess.run(
            prefix + [args.adb, *a], check=check, capture_output=True, text=True, timeout=1800
        )

    for f in persona.get("media", []):
        src = args.media / f["path"]
        dest = "/sdcard/" + f["path"]
        adb("shell", "mkdir", "-p", str(Path(dest).parent))
        adb("push", str(src), dest)
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as handle:
        handle.write(script(persona))
        local = handle.name
    Path(local).chmod(0o644)
    adb("push", local, "/data/local/tmp/persona.sh")
    Path(local).unlink()
    done = adb("shell", "sh", "/data/local/tmp/persona.sh", check=False)
    adb("shell", "rm", "-f", "/data/local/tmp/persona.sh")
    sys.stdout.write(done.stdout)
    sys.stderr.write(done.stderr[-4000:])
    summary = [line for line in done.stdout.splitlines() if line.startswith("persona:")]
    print(
        json.dumps(
            {
                "summary": summary[-1] if summary else "no summary",
                "contacts": len(persona["contacts"]),
                "sms": len(persona["sms"]),
                "calls": len(persona["calls"]),
            }
        )
    )
    return 0 if summary else 1


if __name__ == "__main__":
    raise SystemExit(main())
