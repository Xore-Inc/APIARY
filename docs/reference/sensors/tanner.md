---
title: Snare/Tanner
description: 'Web application honeypot: requests classified by attack type (LFI, RFI, SQLi, XSS, command execution).'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/tanner/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/tanner/addon.yaml) in apiary-sensors. Change that, not this page.

Web application honeypot: requests classified by attack type (LFI, RFI, SQLi, XSS, command execution).

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP |
| Swarm stack | `tanner` |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| No port of its own | 19091 | 8091 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` |
| Detection | `response_msg.response.message.detection.name` |
| Status | `status` |
| User agents | `headers.user-agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Requests | Events with a value in `path` |
| Attacks detected | `response_msg.response.message.detection.name` is not `index` |

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/tanner/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/tanner/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/tanner/images/tanner)
