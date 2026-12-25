---
title: Multipot
description: 'Low-interaction catch-all: the bytes a client sent before anything answered.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/multipot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/multipot/addon.yaml) in apiary-sensors. Change that, not this page.

Low-interaction catch-all: the bytes a client sent before anything answered.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | VNC, POP3, IMAP, Docker, Elasticsearch, Socks5, Postgresql, REDIS, HL7, ADB |
| Swarm stack | `sensor-multipot` |
| Limits | 1.0 CPU, 640M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 9200/tcp | 19200 | 9200 | Sent along by the relay |
| 5432/tcp | 19432 | 5432 | Sent along by the relay |
| 6379/tcp | 19379 | 6379 | Sent along by the relay |
| 5900/tcp | 19590 | 5900 | Sent along by the relay |
| 2375/tcp | 19375 | 2375 | Sent along by the relay |
| 110/tcp | 19110 | 110 | Sent along by the relay |
| 143/tcp | 19143 | 143 | Sent along by the relay |
| 1080/tcp | 19180 | 1080 | Sent along by the relay |
| 2575/tcp | 19257 | 2575 | Sent along by the relay |
| 5555/tcp | 19555 | 5555 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Protocol | `proto` |
| Client | `client` |
| Passwords | `password` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Handshakes | `event` is `handshake` |
| Auth attempts | `event` is `auth_attempt` |
| Commands | `event` is `command` or `http_request` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/multipot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/multipot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/multipot/images/multipot)
