---
title: Sensors
description: All sensors and what each one records.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from the files `addons/*/addon.yaml` in apiary-sensors. Change that, not this page.

32 sensors are switched on. Each one has a page with its ports, fields and limits.

| Sensor | What it records |
| --- | --- |
| [API honeypot](api-honeypot.md) | Fake API surface: the calls made against it and the status each got. |
| [Beelzebub](beelzebub.md) | Multi-protocol deception: what the emulated service was asked for. |
| [Canarytokens](canarytokens.md) | Canarytokens: which planted token fired, and what the trigger carried. |
| [Cisco ASA](cisco-asa-honeypot.md) | HTTP requests against an emulated Cisco ASA VPN portal, plus IKE on UDP 500. |
| [Citrix ADC](citrix-honeypot.md) | HTTP requests against an emulated Citrix ADC gateway, including CVE-2019-19781 path traversal scans. |
| [CoAP sensor](coap.md) | CoAP: the resources asked for and the readings taken. |
| [Conpot](conpot.md) | Industrial control protocol: the request an attacker sent and the response the emulated device served. |
| [Conpot Guardian](conpot-guardian.md) | Guardian AST tank-gauge emulation: the fuel inventory commands a scanner sends. |
| [Conpot IEC104](conpot-iec104.md) | IEC 60870-5-104 substation emulation: telecontrol start/stop and interrogation commands. |
| [Conpot Kamstrup](conpot-kamstrup.md) | Kamstrup smart-meter emulation: meter register reads and management-protocol commands. |
| [Conpot S7-1200](conpot-s7-1200.md) | Siemens S7-1200 PLC emulation: S7comm and Modbus against a small controller. |
| [Conpot S7-1500](conpot-s7-1500.md) | Siemens S7-1500 PLC emulation: S7comm and Modbus against a large controller. |
| [Cowrie](cowrie.md) | SSH and telnet sessions: the credentials tried and the commands run. |
| [DICOMpot](dicompot.md) | DICOM: which application entities tried to talk to the emulated imaging node. |
| [Dionaea](dionaea.md) | Service emulation: SMB, FTP, MSSQL, MySQL, SIP and PPTP exchanges, and the malware they drop. |
| [DNP3](dnp3.md) | DNP3: the function codes requested against the emulated outstation. |
| [DNS honeypot](dns-honeypot.md) | DNS: the names queried and the record types asked for. |
| [Elasticpot](elasticpot.md) | Elasticsearch emulation: the queries and URLs attackers sent. |
| [Endlessh](endlessh.md) | SSH tarpit: how long a client was held on a banner that never ends. |
| [Galah](galah.md) | LLM-generated web responses: the full request received and the response served back. |
| [HellPot](hellpot.md) | Tarpit: how long a crawler stayed and how many bytes it swallowed. |
| [HTTP honeypot](http-honeypot.md) | Web honeypot behind the reverse proxy: landing pages, logins and exploit paths, with tarpitting. |
| [IPP printer](ipp-printer.md) | IPP: the printer operations asked for, and the size and checksum of what was sent to print. |
| [Mailoney](mailoney.md) | SMTP: the envelopes and messages spammers and relay testers send. |
| [Multipot](multipot.md) | Low-interaction catch-all: the bytes a client sent before anything answered. |
| [Network camera](camera.md) | Camera: the ONVIF operations asked for, the RTSP requests, and how much media each play sent. |
| [OPC UA server](opcua.md) | OPC UA: who asked which service, which nodes were browsed or read, and what was tried against them. |
| [RDP honeypot](rdp-honeypot.md) | RDP: the first connection request, with the name the client claimed in its mstshash cookie (if any) and the security protocols it asked for; the sensor closes before any authentication. |
| [SentryPeer](sentrypeer.md) | SIP / VoIP fraud probing: the SIP request exactly as it arrived. |
| [Snare](snare.md) | Web front end of the tanner group (vendored snare). It ships no events itself: tanner classifies and records every request. |
| [Snare/Tanner](tanner.md) | Web application honeypot: requests classified by attack type (LFI, RFI, SQLi, XSS, command execution). |
| [SonicWall SMA](sonicwall-sma-honeypot.md) | HTTP requests against an emulated SonicWall SMA1000 appliance and its management console relay. |
