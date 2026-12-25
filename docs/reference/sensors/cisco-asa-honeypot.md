---
title: Cisco ASA
description: HTTP requests against an emulated Cisco ASA VPN portal, plus IKE on UDP 500.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/cisco-asa-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cisco-asa-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

HTTP requests against an emulated Cisco ASA VPN portal, plus IKE on UDP 500.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTPS, IKE |
| Swarm stack | `sensor-cisco-asa` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 8443/tcp | 8443 | 8443 | Sent along by the relay |
| 500/udp | 500 | 500 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` or `url` |
| Event | `event` |
| User agent | `user_agent` |
| Paths | `path` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Portal requests | `proto` is `https` |
| IKE exchanges | `proto` is `ike` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cisco-asa-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cisco-asa-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cisco-asa-honeypot/images/cisco-asa-honeypot)
