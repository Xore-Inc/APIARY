---
title: Galah
description: 'LLM-generated web responses: the full request received and the response served back.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/galah/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/addon.yaml) in apiary-sensors. Change that, not this page.

LLM-generated web responses: the full request received and the response served back.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | HTTP |
| Swarm stack | `sensor-galah` |
| Limits | 1.0 CPU, 512M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 8889/tcp | 8888 | 8888 | Added later from the relay's log |
| No port of its own | 8890 | 8890 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Request | `path` |
| Source | `responseMetadata.generationSource` |
| User agent | `user_agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Responses generated | `responseMetadata.generationSource` is `llm` |
| Served from cache | `responseMetadata.generationSource` is `cache` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- Programs in it can't gain more rights.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/images/galah)
