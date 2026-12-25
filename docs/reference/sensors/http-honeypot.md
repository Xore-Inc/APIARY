---
title: HTTP honeypot
description: 'Web honeypot behind the reverse proxy: landing pages, logins and exploit paths, with tarpitting.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/http-honeypot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/http-honeypot/addon.yaml) in apiary-sensors. Change that, not this page.

Web honeypot behind the reverse proxy: landing pages, logins and exploit paths, with tarpitting.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP |
| Swarm stack | `sensor-http` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 8081/tcp | 19081 | 8080 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` |
| Category | `category` |
| Status | `status` |
| User agent | `user_agent` |
| Hosts | `host` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Requests | Events with a value in `path` |
| Login attempts | `category` is `login` |
| Exploit attempts | `category` is `exploit` |
| Tarpitted | `tarpitted` is `true` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/http-honeypot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/http-honeypot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/http-honeypot/images/http-honeypot)
