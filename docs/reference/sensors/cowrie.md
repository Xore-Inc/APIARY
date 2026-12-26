---
title: Cowrie
description: 'SSH and telnet sessions: the credentials tried and the commands run.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/cowrie/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/addon.yaml) in apiary-sensors. Change that, not this page.

SSH and telnet sessions: the credentials tried and the commands run.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SSH, Telnet |
| Swarm stack | `sensor-cowrie` |
| Limits | 2.0 CPU, 1G memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 22/tcp | 19022 | 2222 | Added later from the relay's log |
| 23/tcp | 19023 | 2223 | Added later from the relay's log |
| No port of its own | 19122 | 2224 | Doesn't apply |
| No port of its own | 19123 | 2225 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `eventid` |
| Protocol | `protocol` |
| What happened | `message` |
| Usernames | `username` |
| Passwords | `password` |
| Commands | `input` |
| Client versions | `version` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Login attempts | Events of type `login.failed` or `login.success` |
| Successful logins | Events of type `login.success` |
| Commands run | Events of type `command.input` |
| Files downloaded | Events of type `file.download` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- Programs in it can't gain more rights.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/images/cowrie)
