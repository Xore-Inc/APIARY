---
title: Sensors
description: All sensors with the ports they answer on.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from the files `addons/*/addon.yaml` in apiary-sensors. Change that, not this page.

28 sensors are switched on. Each one has a page with its ports, fields and limits.

| Sensor | Public ports | What it records |
| --- | --- | --- |
| [API honeypot](api-honeypot.md) | 8888/tcp | Fake API surface: the calls made against it and the status each got. |
| [Beelzebub](beelzebub.md) | 2200/tcp, 389/tcp, 8000/tcp, 8880/tcp | Multi-protocol deception: what the emulated service was asked for. |
| [Canarytokens](canarytokens.md) | None | Canarytokens: which planted token fired, and what the trigger carried. |
| [Cisco ASA](cisco-asa-honeypot.md) | 8443/tcp, 500/udp | HTTP requests against an emulated Cisco ASA VPN portal, plus IKE on UDP 500. |
| [Citrix ADC](citrix-honeypot.md) | 4443/tcp | HTTP requests against an emulated Citrix ADC gateway, including CVE-2019-19781 path traversal scans. |
| [Conpot](conpot.md) | 102/tcp, 502/tcp, 44818/tcp, 161/udp, 47808/udp, 623/udp | Industrial control protocol: the request an attacker sent and the response the emulated device served. |
| [Conpot Guardian](conpot-guardian.md) | 10001/tcp | Guardian AST tank-gauge emulation: the fuel inventory commands a scanner sends. |
| [Conpot IEC104](conpot-iec104.md) | 2404/tcp | IEC 60870-5-104 substation emulation: telecontrol start/stop and interrogation commands. |
| [Conpot Kamstrup](conpot-kamstrup.md) | 1025/tcp, 50100/tcp | Kamstrup smart-meter emulation: meter register reads and management-protocol commands. |
| [Conpot S7-1200](conpot-s7-1200.md) | 1102/tcp, 1502/tcp | Siemens S7-1200 PLC emulation: S7comm and Modbus against a small controller. |
| [Conpot S7-1500](conpot-s7-1500.md) | 2102/tcp, 2502/tcp | Siemens S7-1500 PLC emulation: S7comm and Modbus against a large controller. |
| [Cowrie](cowrie.md) | 22/tcp, 23/tcp | SSH and telnet sessions: the credentials tried and the commands run. |
| [DICOMpot](dicompot.md) | 11112/tcp | DICOM: which application entities tried to talk to the emulated imaging node. |
| [Dionaea](dionaea.md) | 21/tcp, 445/tcp, 1433/tcp, 3306/tcp, 27017/tcp, 1723/tcp, 5060/tcp, 5060/udp, 135/tcp, 1883/tcp, 9100/tcp, 11211/tcp, 1900/udp, 69/udp | Service emulation: SMB, FTP, MSSQL, MySQL, SIP and PPTP exchanges, and the malware they drop. |
| [DNP3](dnp3.md) | 20000/tcp | DNP3: the function codes requested against the emulated outstation. |
| [DNS honeypot](dns-honeypot.md) | 53/udp | DNS: the names queried and the record types asked for. |
| [Elasticpot](elasticpot.md) | 9201/tcp | Elasticsearch emulation: the queries and URLs attackers sent. |
| [Endlessh](endlessh.md) | 2022/tcp | SSH tarpit: how long a client was held on a banner that never ends. |
| [Galah](galah.md) | 8889/tcp | LLM-generated web responses: the full request received and the response served back. |
| [HellPot](hellpot.md) | 8080/tcp | Tarpit: how long a crawler stayed and how many bytes it swallowed. |
| [HTTP honeypot](http-honeypot.md) | 8081/tcp | Web honeypot behind the reverse proxy: landing pages, logins and exploit paths, with tarpitting. |
| [Mailoney](mailoney.md) | 25/tcp | SMTP: the envelopes and messages spammers and relay testers send. |
| [Multipot](multipot.md) | 9200/tcp, 5432/tcp, 6379/tcp, 5900/tcp, 2375/tcp, 110/tcp, 143/tcp, 1080/tcp, 2575/tcp, 5555/tcp | Low-interaction catch-all: the bytes a client sent before anything answered. |
| [RDP honeypot](rdp-honeypot.md) | 3389/tcp | RDP: the first connection request, with the name the client claimed in its mstshash cookie (if any) and the security protocols it asked for; the sensor closes before any authentication. |
| [SentryPeer](sentrypeer.md) | 5070/tcp, 5070/udp | SIP / VoIP fraud probing: the SIP request exactly as it arrived. |
| [Snare](snare.md) | None | Web front end of the tanner group (vendored snare). It ships no events itself: tanner classifies and records every request. |
| [Snare/Tanner](tanner.md) | None | Web application honeypot: requests classified by attack type (LFI, RFI, SQLi, XSS, command execution). |
| [SonicWall SMA](sonicwall-sma-honeypot.md) | 8543/tcp | HTTP requests against an emulated SonicWall SMA1000 appliance and its management console relay. |
