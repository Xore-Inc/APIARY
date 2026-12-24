---
title: What APIARY is
description: The parts of APIARY and how they work together, in five minutes.
---

APIARY is a honeypot: a set of fake services that invite attacks, record them and help you understand them. It runs on your own hardware.

This page shows the parts and how they work together. It takes about five minutes.

## The whole system in one picture

![Diagram of the system. Attacks go from the port relay on the public server through a tunnel to the sensors on the home server. From there, events go through log files and the pipeline into Elasticsearch. The analyst uses the dashboard, which asks the backend API.](../assets/diagrams/system-overview.svg)

**The same in words:** Attackers and analysts both arrive at the public server. Attacks go through a tunnel to the sensors on the home server. The sensors write log files, a pipeline adds the attacker's real address and location, and Elasticsearch stores the result. Workers group the events into attackers and campaigns. The dashboard asks the backend API, and only the API talks to the data and the analysis lab.

## Follow one attack

1. **Someone scans the internet** and finds SSH open on the public server. That port belongs to a relay called *portbridge*.
2. **The relay passes the connection on** through a WireGuard tunnel to the sensor *Cowrie*, which pretends to be a Linux machine. The relay notes the attacker's real address.
3. **The attacker logs in, types commands and downloads a file.** Cowrie writes each step as one line in its log file and keeps the file.
4. **The pipeline reads the line,** adds the real address, country and network, and stores the event in Elasticsearch.
5. **You see it in the dashboard:** the session, the commands, and the file, ready to send to the analysis lab.

## The parts

| Part | What it does | Where it runs |
|---|---|---|
| Port relay and web entrance | Take in all traffic from the internet | Public server |
| Network monitor | Watches all traffic with Suricata and Zeek | Public server |
| Sensors | 28 decoys, from SSH to industrial control systems | Home server |
| Pipeline | Adds address and location, ships events | Home server |
| Elasticsearch | Stores events and results | Home server |
| Workers | Group events into attackers and campaigns | Home server |
| Backend API and dashboard | Search, view, analyse, report | Home server |
| Analysis lab | Takes files apart and runs them in throwaway virtual machines | Home server |

The dashboard has its own repository, [apiary-dashboard](https://github.com/Xore-Inc/apiary-dashboard).

## Three rules that keep it safe

> [!NOTE]
> Only the public server faces the internet. The home server opens the tunnel itself, so nobody can reach its sensor ports from the internet directly.

- **Sensors are treated as hostile.** They hand over log files and never connect to the database.
- **Captured files never run on the servers.** The dashboard passes on a file's hash, and only a sandbox virtual machine runs the file.

[Security model](../understand/security-model.md) explains these rules and shows where each one is enforced.

## Where to go next

- Look up a word: [Glossary](glossary.md)
- Change something: [Writing documentation](../contribute/writing-docs.md)
