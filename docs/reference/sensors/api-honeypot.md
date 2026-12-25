---
title: API honeypot
description: 'Fake API surface: the calls made against it and the status each got.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/api-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/api-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

Fake API surface: the calls made against it and the status each got.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP |
| Swarm stack | `sensor-api-honeypot` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 8888/tcp | 18083 | 8080 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` |
| Method | `method` |
| Status | `status` |
| User agent | `user_agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| API calls | Events with a value in `path` |
| Unauthorized (401/403) | `status` is `401` or `403` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/api-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/api-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/http-honeypot/images/http-honeypot)
