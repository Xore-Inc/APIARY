#!/usr/bin/env python3
"""No script talks to a stopped Compose copy of a swarm service (#5007).

The copies on #3956 are stopped rollbacks: `docker exec`, `logs` or `inspect`
on one fails or answers with stale data. Look up the running task instead
(scripts/lib/task-container.sh, or the com.docker.swarm.service.name label)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RETIRED = (
    "hp-apiary-backend(?:-mounted)?|hp-apiary-worker[a-z-]*|hp-services-adapter|hp-filebeat"
    "|hp-evebox|hp-arkime-(?:capture|viewer)|hp-zeek-proxy|hp-pcap-sync"
    "|hp-extracted-file-importer|hp-elasticsearch-shim|hp-yara-scanner|hp-payload-dedupe"
    "|hp-tftp-relay|hp-honeyfs-implant|hp-tanner(?:-api|-web|-phpox)?"
    "|hp-canarytokens-(?:frontend|switchboard|http-router|adapter)|ghidra-revdeck-1"
)
CALL = re.compile(
    r"\bdocker[\s\",']+(?:container[\s\",']+)?(?:exec|logs|inspect|stop|start|restart|top|cp)\b"
    rf"[^\n#|;]*(?<![\w-])(?:{RETIRED})(?![\w-])"
)
# Deliberate: a fallback for a host without the elk stack (#4918), and the
# check whether the retired shim runs, which picks the overlay when it doesn't
# (#4892).
ALLOWED = {"scripts/homeserver-login-status.sh": 1, "scripts/es-security-provision.py": 2}
DIRS = ("scripts", "sandbox", "analysis", "ops", "llm-worker", "ml-worker", ".github")


class RetiredContainerTest(unittest.TestCase):
    def test_no_docker_call_names_a_stopped_copy(self):
        found: dict[str, list[str]] = {}
        for top in DIRS:
            for path in sorted((ROOT / top).rglob("*")):
                name = str(path.relative_to(ROOT))
                if path.suffix not in (".sh", ".py", ".yml", ".service") or "tests" in path.parts:
                    continue
                for line in path.read_text(errors="replace").splitlines():
                    if not line.lstrip().startswith("#") and CALL.search(line):
                        found.setdefault(name, []).append(line.strip())
        extra = {n: lines for n, lines in found.items() if len(lines) != ALLOWED.get(n, 0)}
        self.assertEqual(extra, {})

    def test_the_pattern_matches_what_it_must(self):
        for line in (
            "docker logs --tail 20 hp-filebeat",
            "docker exec -i hp-apiary-backend sh -c x",
            '["docker", "inspect", "-f", "x", "hp-elasticsearch-shim"]',
        ):
            self.assertRegex(line, CALL)
        self.assertNotRegex("docker exec hp-tanner-docker ps", CALL)


if __name__ == "__main__":
    unittest.main()
