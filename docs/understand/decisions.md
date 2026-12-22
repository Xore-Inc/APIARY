---
title: Decisions
description: What was decided, why, and where to read the full discussion.
---

These decisions still hold. Before you reopen one, read its issue: the measurements and sources are there.

## How the system is built

| Decision | Why | Issue |
|---|---|---|
| Every sandbox run starts from a throwaway copy of one prepared image, not from a snapshot | Several runs can share one image, and going back to a clean state only means deleting a file | [#358](https://github.com/Xore-Inc/APIARY/issues/358) |
| Local AI models run in Ollama | llama.cpp and vLLM worked as well in the tests, but the approval of models and the check for changed models are built on Ollama's registry | [#598](https://github.com/Xore-Inc/APIARY/issues/598) |
| Data is not shared with T-Pot's or other vendors' collection services | See [Community threat intel sharing](../community-threat-intel-sharing.md) | [#233](https://github.com/Xore-Inc/APIARY/issues/233) |
| No fake Cisco firewall manager for now. If one is built, the rules below apply | It would attract visitors, but add little that the other decoys don't record | [#3214](https://github.com/Xore-Inc/APIARY/issues/3214) |

## Rules for a decoy that imitates a management console

A decoy records what is tried. It must never become the thing it imitates.

- It never signs anyone in, and never shapes an answer to look like a successful login.
- It never unpacks, runs or evaluates anything from a request. It may recognise a format by its first bytes.
- It never calls an address that came from a request, and has no route to the internet unless catching files needs one.
- It never contains the vendor's real software, real certificates or real names.
- Bait credentials belong to one product only.
- Its events are marked as simulated, and an event is named after what was seen, never after a successful attack.

## Threats we looked into

Each one was checked against what the sensors really record.

| Topic | Result | Issue |
|---|---|---|
| MCPoison (CVE-2025-54136) | No sensor. It attacks the developer's own machine, so a server never sees it | [#2649](https://github.com/Xore-Inc/APIARY/issues/2649) |
| Poisoned `llms.txt` files | We don't register bait packages in public registries | [#2689](https://github.com/Xore-Inc/APIARY/issues/2689) |
| RedTail through open Docker APIs | Already recorded by the existing Docker decoy | [#2721](https://github.com/Xore-Inc/APIARY/issues/2721) |
| New MCP version (July 2026) | Its three new attack surfaces need new decoy features, not new queries | [#2737](https://github.com/Xore-Inc/APIARY/issues/2737) |
| Aurora ransomware with an AI agent | None of the five proposed signatures was fit for use. The one based on randomness never matched in 50,000 commands | [#2748](https://github.com/Xore-Inc/APIARY/issues/2748) |
| LiteLLM and Starlette (CVE-2026-42271, CVE-2026-48710) | Not exposed here. A decoy for it would be a new feature | [#2777](https://github.com/Xore-Inc/APIARY/issues/2777) |
| Docker archive API (CVE-2026-41567) | Both hosts already ran a fixed version | [#2824](https://github.com/Xore-Inc/APIARY/issues/2824) |
| Artifactory (CVE-2026-82329) | Not used here. No decoy built | [#2861](https://github.com/Xore-Inc/APIARY/issues/2861) |
| GitSpawn | No exposure: nothing here runs git on a repository someone else delivered | [#2891](https://github.com/Xore-Inc/APIARY/issues/2891) |
| Short SSH sessions without a shell | Session length is a poor measure of interest: most visitors only check whether a machine is real | [#2903](https://github.com/Xore-Inc/APIARY/issues/2903) |
| Switchvox (CVE-2026-9586) | Recognised by the web decoy | [#2919](https://github.com/Xore-Inc/APIARY/issues/2919) |
| NetScaler sign-in (CVE-2026-19490) | Requests to the affected pages are recognised by the Citrix decoy | [#2977](https://github.com/Xore-Inc/APIARY/issues/2977) |
| SonicWall SMA1000 (CVE-2026-83548, CVE-2026-83549) | Got its own decoy | [#3011](https://github.com/Xore-Inc/APIARY/issues/3011) |
| Cisco firewall manager and Interlock | Only one of the three weaknesses is linked to Interlock | [#3180](https://github.com/Xore-Inc/APIARY/issues/3180) |
| TeamCity (CVE-2026-63077) | Recognised by the web decoy | [#3189](https://github.com/Xore-Inc/APIARY/issues/3189) |
| Roundcube (CVE-2026-48842) | Recognised by the web decoy | [#3364](https://github.com/Xore-Inc/APIARY/issues/3364) |
| Attacks on Ollama servers | We don't imitate Ollama's management API. The prompt attacks from the study are recognised | [#3394](https://github.com/Xore-Inc/APIARY/issues/3394) |
| Attacks hidden by double encoding | Recognised, also across two requests. The use of public relays is not detected | [#3430](https://github.com/Xore-Inc/APIARY/issues/3430) |
| NetScaler (CVE-2026-88771, CVE-2026-88772) | The Citrix decoy marks matching requests as a guess, because the real attack isn't public | [#3467](https://github.com/Xore-Inc/APIARY/issues/3467) |
| CARBONATO botnet | No decoy lets a visitor change an AI agent's instructions, so there's nothing to record yet | [#3476](https://github.com/Xore-Inc/APIARY/issues/3476) |
