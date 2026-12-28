---
title: Network camera
description: 'Camera: the ONVIF operations asked for, the RTSP requests, and how much media each play sent.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/camera/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/camera/addon.yaml) in apiary-sensors. Change that, not this page.

Camera: the ONVIF operations asked for, the RTSP requests, and how much media each play sent.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | RTSP, ONVIF |
| Swarm stack | `sensor-camera` |
| Limits | 1.0 CPU, 128M memory |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| No port of its own | 19554 | 8554 | Doesn't apply |
| No port of its own | 19899 | 8899 | Doesn't apply |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| Event | `event` |
| Method | `method` |
| Operation | `operation` |
| Status | `status` |
| User | `username` |
| Media bytes sent | `media_bytes` |
| Receiver reports | `receiver_reports` |
| Client programs | `user_agent` |
| Paths asked for | `path` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| Stream addresses handed out | `event` is `stream_uri` |
| Streams described | `event` is `describe` |
| Plays started | `event` is `play` |
| Plays that sent pictures | `event` is `media` |
| Still pictures sent | `event` is `snapshot` |
| Changes refused | `event` is `write_attempt` |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/camera/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/camera/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/camera/images/camera)
