# Research: CVE-2026-76504 — Cisco Catalyst SD-WAN Manager, unauthenticated authentication bypass — coverage (#3488)

**Verdict: inventory only.** No sensor in this fleet emulates Cisco Catalyst SD-WAN Manager, so no detector can see this product's traffic. Nothing in the repository's sensors, rules or decoys is changed. The row below is the coverage record.

Gathered 2026-12-24 from the primary sources named here, against `origin/main` at `e0671d0b9`.

## 1. Sources, and what each one says

| Source | Establishes | Does not contain |
|---|---|---|
| Cisco security advisory `cisco-sa-sdwan-webauth-xr8beuuU`, version 1.1 (Final), first published 2026-09-30, last updated 2026-10-02 | CVE-2026-76504, CWE-177, CVSS 3.1 base 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H), affects Catalyst SD-WAN Manager regardless of configuration, no workarounds, the first fixed release per train (table in §2) | the request shape (not written here) |
| CISA Known Exploited Vulnerabilities catalog, version 2026.12.23 (released 2026-12-23) | entry CVE-2026-76504: vendor Cisco, product Catalyst SD-WAN Manager, `dateAdded` 2026-09-30, `dueDate` 2026-10-03, ransomware use "Unknown" | vendor advisory detail |

The advisory's indicators section says the indicators can also occur in normal operation and must be read against the network's normal posture. The advisory's own example is a percent-encoded form of the authentication path. This document does not repeat that string; the detector question below depends on whether a sensor ever serves that path.

## 2. Fixed releases (vendor advisory, table "Fixed Releases")

| Release train | First fixed release |
|---|---|
| earlier than 20.9 | migrate to a fixed release |
| 20.9 | 20.9.10.1 |
| 20.12 | 20.12.8.2 |
| 20.15 | 20.15.6.1 |
| 20.18 | 20.18.4.1 |
| 26.1 | 26.1.2.1 |
| 26.2 | 26.2.1 |

The advisory also states that the cloud-managed release 20.15.605 carries the fix and needs no user action.

## 3. Inventory row

| CVE | Product | Advisory | Fixed releases | KEV `dateAdded` / `dueDate` | Evidence level | What our sensors would see |
|---|---|---|---|---|---|---|
| CVE-2026-76504 | Cisco Catalyst SD-WAN Manager | cisco-sa-sdwan-webauth-xr8beuuU (v1.1) | per §2 | 2026-09-30 / 2026-10-03 | vendor exposure (no confirmed compromise, no observed activity recorded here) | nothing: no sensor serves this product's management interface, so no request of this kind can reach a sensor |

## 4. Limits

- No detector is added: a detector cannot fire on traffic the fleet never receives. The question of a detector returns only if a sensor starts to emulate the product's path.
- No patched or unpatched flag is recorded. The applicability of a fixed release is decided by the owner of each SD-WAN installation, from the advisory's table.
- A search of the stored events on 2026-12-24 found no request to the product's authentication path, in any encoding tried. The store reached back to 2026-12-03 only, so this covers about three weeks, not 90 days, and only the event indices (not the reverse-proxy or port-relay logs).
- Re-checked on 2026-12-25 against advisory version 1.1 and KEV catalog 2026.12.23: the facts above are unchanged.
