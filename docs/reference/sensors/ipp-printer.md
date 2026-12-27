---
title: IPP printer
description: 'IPP: the printer operations asked for, and the size and checksum of what was sent to print.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/ipp-printer/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/ipp-printer/addon.yaml) in apiary-sensors. Change that, not this page.

IPP: the printer operations asked for, and the size and checksum of what was sent to print.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | IPP |
| Swarm stack | `sensor-ipp-printer` |
| Limits | 1.0 CPU, 128M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| No port of its own | 19631 | 631 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Operation | `operation` |
| Status | `ipp_status` |
| Job name | `job_name` |
| User | `requesting_user_name` |
| Format | `document_format` |
| Document checksum | `document_sha256` |
| Client programs | `user_agent` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Requests | `event` is `ipp_request` or `ipp_malformed` or `aborted` or `handler_panic` or `rejected` |
| Succeeded | `ipp_status` is `successful-ok` |
| Succeeded with ignored attributes | `ipp_status` is `successful-ok-ignored-or-substituted-attributes` |
| Answered with an error | `ipp_status` is `client-error-bad-request` or `client-error-attributes-or-values-not-supported` or `client-error-not-possible` or `client-error-not-found` or `client-error-request-entity-too-large` or `client-error-document-format-not-supported` or `server-error-operation-not-supported` or `server-error-version-not-supported` |
| No reply, outcome unknown | `event` is `aborted` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/ipp-printer/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/ipp-printer/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/ipp-printer/images/ipp-printer)
