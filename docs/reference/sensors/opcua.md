---
title: OPC UA server
description: 'OPC UA: who asked which service, which nodes were browsed or read, and what was tried against them.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/opcua/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/opcua/addon.yaml) in apiary-sensors. Change that, not this page.

OPC UA: who asked which service, which nodes were browsed or read, and what was tried against them.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | OPCUA |
| Swarm stack | `sensor-opcua` |
| Limits | 1.0 CPU, 384M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| No port of its own | 19840 | 4840 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Service | `operation` |
| Status | `status` |
| Items | `items` |
| Bad items | `results_bad` |
| Nodes | `node_ids` |
| Client | `application_uri` |
| User | `username` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Requests | `event` is `opcua_request` |
| Answered | `status` is `Good` |
| Refused | `status` is `BadServiceUnsupported` or `BadUserAccessDenied` or `BadIdentityTokenRejected` or `BadTooManyOperations` or `BadTooManySessions` or `BadResponseTooLarge` |
| Items denied or unknown | `item_status` is `BadUserAccessDenied` or `BadNodeIdUnknown` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/opcua/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/opcua/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/opcua/images/opcua)
