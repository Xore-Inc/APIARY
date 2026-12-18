#!/usr/bin/env python3
"""#4171: the SBOM step passes --publish-dir only when PUBLISH_DIR has a value.

PUBLISH_DIR is empty on the GitHub-hosted fallback, and
scripts/generate-image-sbom.sh rejects an empty --publish-dir, so the
unconditional form failed the backend-service row on every fallback run.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = (REPO / ".github" / "workflows" / "containers.yml").read_text()


def test_publish_dir_is_conditional():
    assert '--publish-dir "$PUBLISH_DIR"; then' not in WORKFLOW
    assert re.search(
        r'if \[ -n "\$PUBLISH_DIR" \]; then\s+publish=\(--publish-dir "\$PUBLISH_DIR"\)', WORKFLOW
    )
    assert '"${publish[@]}"; then' in WORKFLOW


def test_fallback_still_sets_an_empty_publish_dir():
    # The empty value on the fallback is intended (ephemeral /var); only the
    # way it is passed changed.
    assert "needs.ci-target.outputs.homeserver == 'true' && '/var/image-sbom' || ''" in WORKFLOW
