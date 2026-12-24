---
title: Glossary
description: The words these pages use, each with one meaning.
---

These pages use one word for each thing. This is the list.

## The system

| Word | Meaning |
|---|---|
| **Honeypot** | A system that exists only to be attacked, so that you can watch. |
| **Sensor** | One decoy service, for example a fake SSH server. |
| **Decoy** | Anything fake that an attacker is meant to find: a service, a file, a password. |
| **Persona** | The identity a sensor pretends to have: device type, version, host name. |
| **Public server** | The rented server that faces the internet. It relays traffic and holds no sensors. |
| **Home server** | The machine that runs the sensors, the data and the analysis. Nothing on it is open to the internet. |
| **Tunnel** | The encrypted WireGuard connection between the two servers. |
| **Port relay** | *portbridge*, the program that passes connections from the public server to the sensors. |
| **Stack** | A group of services that are deployed together with Docker Swarm. |
| **Add-on** | A sensor with its description in one file, `addon.yaml`. The stack, ports and settings are generated from it. |
| **Worker** | A background program that reads events and writes results. |
| **Dashboard** | The website where you search, look at and analyse what was recorded. |
| **Backend API** | The program behind the dashboard. It does all the work with the data. |

## What gets recorded

| Word | Meaning |
|---|---|
| **Event** | One thing that happened: a connection, a login attempt, a command. |
| **Session** | All events of one connection to one sensor. |
| **Attacker** | Events that belong to the same origin, for example the same address or the same key. |
| **Campaign** | Attackers that belong together, for example because they use the same file. |
| **Payload** | A file that an attacker left behind or tried to download. |
| **Indicator** (IOC) | A sign you can search for elsewhere: an address, a domain, a file hash. |
| **Hash** | A fingerprint of a file. The same content always has the same hash. These pages mean SHA-256. |
| **Attribution** | Finding the attacker's real address, although the sensor only sees the tunnel. |

## Analysis

| Word | Meaning |
|---|---|
| **Analysis lab** | The tools that take a payload apart or run it. |
| **Static analysis** | Reading a file without running it. |
| **Sandbox** | A virtual machine in which a payload runs while everything it does is recorded. |
| **Run** | One analysis of one payload in the sandbox. |
| **Golden image** | The clean copy of a virtual machine from which each run starts. |
| **YARA rule** | A pattern that recognises a family of files. |
| **Verdict** | The result of an analysis in one word, for example *malicious*. |
| **Anomaly score** | How unusual an event is compared with what is normal here. High doesn't mean dangerous. |

## Abbreviations

| Short | Long |
|---|---|
| **C2** | Command and control: the server an infected machine takes orders from |
| **ICS** | Industrial control system |
| **CIDR** | A range of addresses, for example `192.0.2.0/24` |
| **ASN** | The number of a network operator |
| **PCAP** | A recording of network traffic |
| **RBAC** | Rights by role |
