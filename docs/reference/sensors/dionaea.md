---
title: Dionaea
description: 'Service emulation: SMB, FTP, MSSQL, MySQL, SIP and PPTP exchanges, and the malware they drop.'
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from [`addons/dionaea/addon.yaml`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dionaea/addon.yaml) in apiary-sensors. Change that, not this page.

Service emulation: SMB, FTP, MSSQL, MySQL, SIP and PPTP exchanges, and the malware they drop.

## At a glance

| Topic | Value |
| --- | --- |
| Protocols | SMB, SIP, FTP, MSSQL, PPTP, MSRPC, MYSQL, Mongodb, MQTT, Memcached, Printer, TFTP, UPNP |
| Swarm stack | `sensor-dionaea` |
| Events are stored in | `honeypot-v2-*` |

## Ports

| Public | Home server | Container | Attacker's address |
| --- | --- | --- | --- |
| 21/tcp | 21 | 21 | Added later from the relay's log |
| 445/tcp | 445 | 445 | Added later from the relay's log |
| 1433/tcp | 1433 | 1433 | Added later from the relay's log |
| 3306/tcp | 3306 | 3306 | Added later from the relay's log |
| 27017/tcp | 27017 | 27017 | Added later from the relay's log |
| 1723/tcp | 1723 | 1723 | Added later from the relay's log |
| 5060/tcp | 5060 | 5060 | Added later from the relay's log |
| 5060/udp | 5060 | 5060 | Added later from the relay's log |
| 135/tcp | 135 | 135 | Added later from the relay's log |
| 1883/tcp | 1883 | 1883 | Added later from the relay's log |
| 9100/tcp | 9100 | 9100 | Added later from the relay's log |
| 11211/tcp | 11211 | 11211 | Added later from the relay's log |
| No port of its own | 69 | 69 | Doesn't apply |
| 1900/udp | 1900 | 1900 | Added later from the relay's log |
| 69/udp | 1069 | 1069 | Added later from the relay's log |

## What it records

The dashboard shows these fields. In Elasticsearch each name starts with `honeypot.`.

| Shown as | Field |
| --- | --- |
| What | `origin` |
| Protocol | `connection.protocol` |
| Usernames | `canonical_user` |

## What the dashboard counts

| Number | Counts |
| --- | --- |
| SMB sessions | `connection.protocol` is `smbd` |
| Logins tried | Events with a value in `credentials` |
| Binaries captured | Events of type `file.download` |

## Files

- [Description of the sensor](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dionaea/addon.yaml)
- [Stack file](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dionaea/stack.yml)
- [Source code](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dionaea/images/dionaea)
