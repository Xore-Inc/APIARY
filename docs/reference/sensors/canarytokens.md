---
title: Canarytokens
description: 'Canarytokens: which planted token fired, and what the trigger carried.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/canarytokens/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/canarytokens/addon.yaml) in apiary-sensors. Change that, not this page.

Canarytokens: which planted token fired, and what the trigger carried.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP, HTTPS, DNS |
| Swarm stack | `canarytokens` |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| No port of its own | 19426 | 8082 | Doesn't apply |
| No port of its own | 19354 | 5354 | Doesn't apply |
| No port of its own | 19427 | 8083 | Doesn't apply |
| No port of its own | 19643 | 6443 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Token type | `token_type` |
| Channel | `channel` |
| Memo | `memo` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Tokens fired | Events with a value in `token_type` |

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/canarytokens/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/canarytokens/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/canarytokens/images/canarytokens-adapter)
