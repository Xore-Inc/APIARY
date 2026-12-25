---
title: Snare
description: 'Web front end of the tanner group (vendored snare). It ships no events itself: tanner classifies and records every request.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/snare/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/snare/addon.yaml) in apiary-sensors. Change that, not this page.

Web front end of the tanner group (vendored snare). It ships no events itself: tanner classifies and records every request.

## At a glance

| Topic | Value |
| --- | --- |
| Swarm stack | `sensor-snare` |
| Limits | 2.0 CPU, 1G memory |
| Events are stored in | None of its own |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| No port of its own | 19082 | 8080 | Doesn't apply |

## Protection

- Its file system can't be changed.
- It has no Linux capabilities, except `SETUID`, `SETGID`.
- Programs in it can't gain more rights.
- It has a network of its own.

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/snare/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/snare/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/snare/images/snare)
