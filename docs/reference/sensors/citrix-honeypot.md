---
title: Citrix ADC
description: HTTP requests against an emulated Citrix ADC gateway, including CVE-2019-19781 path traversal scans.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/citrix-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/citrix-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

HTTP requests against an emulated Citrix ADC gateway, including CVE-2019-19781 path traversal scans.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTPS |
| Swarm stack | `sensor-citrix` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 4443/tcp | 443 | 443 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` or `url` |
| Event | `event` |
| User agent | `user_agent` |
| Paths | `path` |
| JA4 fingerprints | `canonical_fingerprint` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Requests | Events with a value in `path` |
| CVE-2019-19781 scans | `path` contains `/vpns/` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/citrix-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/citrix-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/citrix-honeypot/images/citrix-honeypot)
