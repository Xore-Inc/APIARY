# Alarms

A problem opens one GitHub issue, and the issue closes itself when the problem is
gone (#4987, #4999). GitHub's own schedule starts a watch only a few times a day,
so everything here runs from systemd timers on our hosts.

| Part | Runs on | Does |
|---|---|---|
| `apiary-unit-alarm` | every host | `OnFailure=` calls it; it writes down which service failed and since when |
| `apiary-alarm-collect.py` | backup host, every 2 min | probes the public routes, reads every host's list, opens and closes the issues |
| `apiary-watch@NAME.timer` | see `watches.txt` | runs the scripts in `scripts/*-watch.py`, which keep their own issues |
| `alarm-heartbeat-watch.yml` | GitHub | opens an issue when the collector itself is silent for an hour |

## When an issue opens

Label `ops-alarm`, one issue per problem:

| Problem | Opens after |
|---|---|
| public routes do not answer as expected | 3 rounds in a row (about 6 minutes) |
| a host's list cannot be read | 5 rounds in a row (about 10 minutes) |
| a service fails | 3 failures in a row, or 30 minutes without a success |
| a watched timer is stopped or has no next run | 3 rounds in a row |

It closes after two good rounds. The issues are public, so they name a route by
its label and a host by its role, never a URL, an address or a log line.

A unit may say one thing about its own failure: a few plain words, such as a file
name, in `/var/lib/apiary-alarm/<unit>.note`. It is copied into the alarm, which is
public; `backup-honeypot.service` writes one.

## Give a service an alarm

Add it to `hosts/<host>.txt` and install again on that host:

```bash
sudo ops/alarms/install-unit-alarm.sh ops/alarms/hosts/homeserver.txt
```

The service itself needs no change: the installer adds the drop-in
`10-apiary-alarm.conf` with `OnFailure=apiary-unit-alarm@%n.service`. If its timer
has another name, put that name in the second column. A host whose list the
collector should read also needs a row under `hosts` in
`/etc/apiary/alarm-collect.json` on the backup host.

Another installer may add its own service to `/etc/apiary/alarm-units.txt`. With a
drop-in of another name its entry stays when ours runs again.

A service that exits 1 to say "I found something" and keeps its own issue does
not belong in the list.

## Install

```bash
sudo ops/alarms/install-unit-alarm.sh ops/alarms/hosts/<host>.txt   # every host
sudo ops/alarms/install-watches.sh homeserver                       # homeserver
sudo ops/alarms/install-watches.sh backup-host                      # backup host
sudo install -m 0640 -g xore ops/alarms/alarm-collect.example.json /etc/apiary/alarm-collect.json
sudo ops/alarms/install-collector.sh                                # backup host
```

Fill in the real public URLs in `/etc/apiary/alarm-collect.json` before the last
step. Install again after a change to one of the scripts:
`scripts/live-file-drift-check.py` reports a homeserver or VPS copy that is behind.

## Try it

```bash
sudo systemd-run --unit alarm-test false                 # a failing unit
sudo /usr/local/libexec/apiary-unit-alarm record alarm-test.service
sudo /usr/local/libexec/apiary-unit-alarm list
sudo rm /var/lib/apiary-alarm/alarm-test.service.json; sudo systemctl reset-failed alarm-test
```

For the whole path, put a wrong expected status in `alarm-collect.json`, wait for
the issue, and put the right one back.

## When the collector is silent

On the backup host: `systemctl status apiary-alarm-collect.timer` and
`journalctl -u apiary-alarm-collect.service`. The usual causes are a `gh` login
that expired and a host that does not answer over ssh.
