---
title: DICOMpot
description: 'DICOM: which application entities tried to talk to the emulated imaging node.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/dicompot/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dicompot/addon.yaml) in apiary-sensors. Change that, not this page.

DICOM: which application entities tried to talk to the emulated imaging node.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | DICOM |
| Swarm stack | `sensor-dicompot` |
| Limits | 1.0 CPU, 256M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 11112/tcp | 11112 | 11112 | Sent along by the relay |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Calling AE | `calling_ae` |
| Called AE | `called_ae` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Associations | `event` is `associate` |
| Queries (C-FIND) | `event` is `c_find` |
| Stores (C-STORE) | `event` is `c_store` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dicompot/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dicompot/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dicompot/images/dicompot)
