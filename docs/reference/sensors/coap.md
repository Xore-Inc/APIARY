---
title: CoAP sensor
description: 'CoAP: the resources asked for and the readings taken.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/coap/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/coap/addon.yaml) in apiary-sensors. Change that, not this page.

CoAP: the resources asked for and the readings taken.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | COAP |
| Swarm stack | `sensor-coap` |
| Limits | 0.5 CPU, 64M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 5683/udp | 19683 | 5683 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Method | `method` |
| Path | `path` |
| Response | `response` |
| Request bytes | `req_bytes` |
| Reply bytes | `resp_bytes` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Resource discoveries | `event` is `discovery` |
| Successful reads | `event` is `read` |
| Missing resources | `event` is `not_found` |
| Repeated datagrams | `event` is `duplicate` |
| Write attempts | `event` is `write_attempt` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/coap/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/coap/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/coap/images/coap)
