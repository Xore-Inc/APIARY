---
title: Ports
description: Which port leads to which sensor, and which ports the home server uses itself.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from `addons/*/addon.yaml` in apiary-sensors and the stack files. Change that, not this page.

## Public ports

These ports of the public server lead through the tunnel to a sensor.

| Public | Sensor | Home server |
| --- | --- | --- |
| 21/tcp | [Dionaea](sensors/dionaea.md) | 21 |
| 22/tcp | [Cowrie](sensors/cowrie.md) | 19022 |
| 23/tcp | [Cowrie](sensors/cowrie.md) | 19023 |
| 25/tcp | [Mailoney](sensors/mailoney.md) | 25 |
| 53/udp | [DNS honeypot](sensors/dns-honeypot.md) | 19053 |
| 69/udp | [Dionaea](sensors/dionaea.md) | 1069 |
| 102/tcp | [Conpot](sensors/conpot.md) | 102 |
| 110/tcp | [Multipot](sensors/multipot.md) | 19110 |
| 135/tcp | [Dionaea](sensors/dionaea.md) | 135 |
| 143/tcp | [Multipot](sensors/multipot.md) | 19143 |
| 161/udp | [Conpot](sensors/conpot.md) | 19161 |
| 389/tcp | [Beelzebub](sensors/beelzebub.md) | 19389 |
| 445/tcp | [Dionaea](sensors/dionaea.md) | 445 |
| 500/udp | [Cisco ASA](sensors/cisco-asa-honeypot.md) | 500 |
| 502/tcp | [Conpot](sensors/conpot.md) | 502 |
| 623/udp | [Conpot](sensors/conpot.md) | 623 |
| 1025/tcp | [Conpot Kamstrup](sensors/conpot-kamstrup.md) | 1025 |
| 1080/tcp | [Multipot](sensors/multipot.md) | 19180 |
| 1102/tcp | [Conpot S7-1200](sensors/conpot-s7-1200.md) | 1102 |
| 1433/tcp | [Dionaea](sensors/dionaea.md) | 1433 |
| 1502/tcp | [Conpot S7-1200](sensors/conpot-s7-1200.md) | 1502 |
| 1723/tcp | [Dionaea](sensors/dionaea.md) | 1723 |
| 1883/tcp | [Dionaea](sensors/dionaea.md) | 1883 |
| 1900/udp | [Dionaea](sensors/dionaea.md) | 1900 |
| 2022/tcp | [Endlessh](sensors/endlessh.md) | 19024 |
| 2102/tcp | [Conpot S7-1500](sensors/conpot-s7-1500.md) | 2102 |
| 2200/tcp | [Beelzebub](sensors/beelzebub.md) | 19220 |
| 2375/tcp | [Multipot](sensors/multipot.md) | 19375 |
| 2404/tcp | [Conpot IEC104](sensors/conpot-iec104.md) | 2404 |
| 2502/tcp | [Conpot S7-1500](sensors/conpot-s7-1500.md) | 2502 |
| 2575/tcp | [Multipot](sensors/multipot.md) | 19257 |
| 3306/tcp | [Dionaea](sensors/dionaea.md) | 3306 |
| 3389/tcp | [RDP honeypot](sensors/rdp-honeypot.md) | 3389 |
| 4443/tcp | [Citrix ADC](sensors/citrix-honeypot.md) | 443 |
| 5060/tcp | [Dionaea](sensors/dionaea.md) | 5060 |
| 5060/udp | [Dionaea](sensors/dionaea.md) | 5060 |
| 5070/tcp | [SentryPeer](sensors/sentrypeer.md) | 5070 |
| 5070/udp | [SentryPeer](sensors/sentrypeer.md) | 5070 |
| 5432/tcp | [Multipot](sensors/multipot.md) | 19432 |
| 5555/tcp | [Multipot](sensors/multipot.md) | 19555 |
| 5900/tcp | [Multipot](sensors/multipot.md) | 19590 |
| 6379/tcp | [Multipot](sensors/multipot.md) | 19379 |
| 8000/tcp | [Beelzebub](sensors/beelzebub.md) | 19800 |
| 8080/tcp | [HellPot](sensors/hellpot.md) | 8080 |
| 8081/tcp | [HTTP honeypot](sensors/http-honeypot.md) | 19081 |
| 8443/tcp | [Cisco ASA](sensors/cisco-asa-honeypot.md) | 8443 |
| 8543/tcp | [SonicWall SMA](sensors/sonicwall-sma-honeypot.md) | 8543 |
| 8880/tcp | [Beelzebub](sensors/beelzebub.md) | 19880 |
| 8888/tcp | [API honeypot](sensors/api-honeypot.md) | 18083 |
| 8889/tcp | [Galah](sensors/galah.md) | 8888 |
| 9100/tcp | [Dionaea](sensors/dionaea.md) | 9100 |
| 9200/tcp | [Multipot](sensors/multipot.md) | 19200 |
| 9201/tcp | [Elasticpot](sensors/elasticpot.md) | 9201 |
| 10001/tcp | [Conpot Guardian](sensors/conpot-guardian.md) | 10001 |
| 11112/tcp | [DICOMpot](sensors/dicompot.md) | 11112 |
| 11211/tcp | [Dionaea](sensors/dionaea.md) | 11211 |
| 20000/tcp | [DNP3](sensors/dnp3.md) | 20000 |
| 27017/tcp | [Dionaea](sensors/dionaea.md) | 27017 |
| 44818/tcp | [Conpot](sensors/conpot.md) | 44818 |
| 47808/udp | [Conpot](sensors/conpot.md) | 47808 |
| 50100/tcp | [Conpot Kamstrup](sensors/conpot-kamstrup.md) | 50100 |

Web requests on 80 and 443 go to Traefik first, which sorts them by name. That is how the sensors without a port of their own are reached.

## Other ports on the home server

The internet can't open these directly. Some have a web page behind a sign-in on the public server.

| Port | Stack | Service |
| --- | --- | --- |
| 9090/tcp | `ghidra` | `ghidra` |
| 9091/tcp | `ghidra` | `statictools` |
| 11434/tcp | `ghidra` | `ollama-loopback` |
| 11436/tcp | `llm-bench` | `relay` |
| 15555/tcp | `ci-mirror-homeserver` | `mirror` |
| 15555/tcp | `ci-mirror-precision` | `mirror` |
| 18080/tcp | `keycloak` | `keycloak` |
| 19080/tcp | `elk` | `arkime-viewer` |
| 19092/tcp | `dashboard` | `dashboard` |
| 19428/tcp | `honeyfs-implant` | `implant` |
| 19500/tcp | `ghidra` | `revdeck` |
| 19601/tcp | `kibana` | `kibana` |
| 19636/tcp | `elk` | `evebox` |
| 27018/tcp | `cape-mongo` | `mongo` |
