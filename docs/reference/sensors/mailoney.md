---
title: Mailoney
description: 'SMTP: the envelopes and messages spammers and relay testers send.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/mailoney/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/mailoney/addon.yaml) in apiary-sensors. Change that, not this page.

SMTP: the envelopes and messages spammers and relay testers send.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SMTP |
| Swarm stack | `sensor-mailoney` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 25/tcp | 25 | 25 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| AUTH login | `username` |
| Command or message | `command` or `body_preview` |
| Size | `size` |
| SMTP commands | `command` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Envelopes | `event` is `envelope` |
| Messages | `event` is `mail-body` |
| AUTH logins | `event` is `login` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- Programs in it can't gain more rights.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/mailoney/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/mailoney/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/mailoney/images/mailoney)
