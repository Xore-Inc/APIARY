#!/bin/sh
# Run the persona step only from the apiary-sensors commit this stack is pinned at (#5342).
# scripts/install-homeserver.sh makes the checkout (step_module_checkout) and is its only owner.
set -eu
want=$(cat "${PIN:-/etc/apiary-sensors.commit}")
stack=${STACK_ROOT:-/stack}
have=$(cat "$stack/.git/HEAD" 2>/dev/null || true)
if [ -z "$want" ] || [ "$have" != "$want" ]; then
  echo "persona-apply: the apiary-sensors checkout is at '${have:-nothing}', this stack needs $want." >&2
  echo "Run step_module_checkout of scripts/install-homeserver.sh (docs/MODULES.md)." >&2
  exit 1
fi
exec python3 "$stack/personas/apply_personas.py"
