---
title: Beelzebub
description: 'Multi-protocol deception: what the emulated service was asked for.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/beelzebub/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/beelzebub/addon.yaml) in apiary-sensors. Change that, not this page.

Multi-protocol deception: what the emulated service was asked for.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SSH, LDAP, HTTP, MCP |
| Swarm stack | `sensor-beelzebub` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 2200/tcp | 19220 | 2200 | Added later from the relay's log |
| 389/tcp | 19389 | 389 | Added later from the relay's log |
| 8000/tcp | 19800 | 8000 | Added later from the relay's log |
| 8880/tcp | 19880 | 8880 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Protocol | `protocol` |
| Request | `path` |
| Status | `status` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| HTTP requests | `protocol` is `HTTP` |
| SSH commands | `protocol` is `SSH` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities, except `NET_BIND_SERVICE`.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/beelzebub/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/beelzebub/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/beelzebub/images/beelzebub)
