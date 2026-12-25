---
title: SentryPeer
description: 'SIP / VoIP fraud probing: the SIP request exactly as it arrived.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/sentrypeer/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sentrypeer/addon.yaml) in apiary-sensors. Change that, not this page.

SIP / VoIP fraud probing: the SIP request exactly as it arrived.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SIP |
| Swarm stack | `sensor-sentrypeer` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 5070/tcp | 5070 | 5060 | Added later from the relay's log |
| 5070/udp | 5070 | 5060 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Method | `sip_method` |
| Called number | `called_number` |
| User agent | `sip_user_agent` or `user_agent` |
| User agents | `sip_user_agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| SIP requests | Events with a value in `sip_method` |
| Call attempts (INVITE) | `sip_method` is `INVITE` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sentrypeer/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sentrypeer/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sentrypeer/images/sentrypeer)
