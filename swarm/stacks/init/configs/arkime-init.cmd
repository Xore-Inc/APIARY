set -e
rm -f /markers/arkime-init.done
# Wait for Elasticsearch to be ready
es_curl() { if [ -n "${ARKIME__elasticsearchBasicAuth:-}" ]; then printf 'user = "%s"\n' "$ARKIME__elasticsearchBasicAuth" | curl -K - "$@"; else curl "$@"; fi; }
until es_curl -sf "$ARKIME__elasticsearch/_cluster/health" > /dev/null; do
  echo "Waiting for Elasticsearch..."; sleep 5
done
# Bootstrap or upgrade the Arkime DB non-interactively. db.pl prompts
# ("INIT" to erase on init over an existing DB, "RED" when cluster
# health is red) and aborts without a TTY - pipe the expected answer.
# INIT is only auto-typed when no Arkime DB exists yet (DB Version -1),
# so it can never wipe existing session data.
# #3343: run it with nothing composable covering Arkime's own index
# families. Elasticsearch refuses to CREATE a legacy template whose
# patterns match an existing composable template, and db.pl init
# deletes and re-creates all three of them, so any composable template
# left over from an earlier run fails db.pl under `set -e`. The one
# that matters is elasticsearch-setup's "*" catch-all: it is created by
# a different one-shot that has already succeeded by then, so one
# unlucky deploy (db.pl init racing that catch-all) leaves a template
# standing that every later deploy trips over -- the stack could never
# finish initialising again without a hand-deleted template. `shadow`
# stashes and deletes whatever covers an Arkime family; the subcommand
# after db.pl puts it all back and regenerates the Arkime templates
# from the legacy ones. See arkime/composable-templates.js. #
# The retry covers the one race a shadow cannot: a template created
# *while* db.pl is running, by elasticsearch-setup's catch-all landing
# mid-run. Both db.pl verbs are safe to re-run, so re-shadow and try
# again rather than wedge the deploy permanently.
arkime_db_run() {
  if /opt/arkime/db/db.pl "$ARKIME__elasticsearch" info 2>/dev/null \
       | grep 'DB Version' | grep -vq -- '-1'; then
    echo RED | /opt/arkime/db/db.pl "$ARKIME__elasticsearch" upgradenoprompt
  else
    echo INIT | /opt/arkime/db/db.pl "$ARKIME__elasticsearch" init
  fi
}
arkime_db_runs=0
until /opt/arkime/bin/node /opt/arkime/composable-templates.js shadow && arkime_db_run; do
  arkime_db_runs=$(( arkime_db_runs + 1 ))
  if [ "$arkime_db_runs" -ge 3 ]; then
    echo "arkime-init: db.pl failed $arkime_db_runs times -- not writing the done marker"
    exit 1
  fi
  echo "arkime-init: db.pl failed, re-shadowing the composable templates and retrying"
done
# #3343: translate the legacy templates db.pl just installed (or
# refreshed) into composable ones -- Elasticsearch ignores legacy
# templates wherever a composable template matches, and this cluster
# always has one. Also restores everything the shadow stashed. #
# #3343: this call was folded into the comment above it by the `>`
# block scalar and so has never actually run; the blank line between
# the comment and the command is what keeps it out of the comment.
/opt/arkime/bin/node /opt/arkime/composable-templates.js
# Create the admin user once, with a real local password (#122, #134,
# #275, #1021). --createOnly makes creation idempotent: once the doc
# exists, every later run hits a version conflict, addUser.js logs
# "User already exists" and leaves the doc untouched rather than
# clobbering admin-managed fields (roles/settings) on every deploy.
#
# #1021: previously --webauthonly set headerAuthEnabled=true and
# replaced passStore with a random, never-recorded value, trusting
# auth-backend's injected X-Auth-User header as the only login path.
# That header is no longer trustworthy post-Keycloak-cutover (nothing
# strips a client-supplied copy of it any more -- see arkime/
# config.ini's own comment), so the admin account now gets a real,
# recorded password via ARKIME_ADMIN_PASSWORD instead.
/opt/arkime/bin/arkime_add_user.sh admin "Admin" \
  "${ARKIME_ADMIN_PASSWORD:?ARKIME_ADMIN_PASSWORD is required}" --admin --createOnly \
  || echo "admin user already exists (createOnly), nothing changed"

# #1021: --createOnly above is a no-op against a doc that already
# exists from before this fix -- every prior deploy created the
# admin account with --webauthonly (headerAuthEnabled=true, a random
# passStore nobody ever recorded). A doc in that exact state has no
# working login at all once header trust is removed, so it needs a
# one-time full repair, not just a field patch: re-run the same
# arkime_add_user.sh call WITHOUT --createOnly (its normal, intended
# "reset this account to a known state" mode, same tool #134 already
# established is safe for that) whenever the existing doc still has
# headerAuthEnabled=true. Once repaired, headerAuthEnabled is false
# and this whole block is a no-op on every later deploy -- it only
# ever fires once per installation, not on every run.
if es_curl -sf "$ARKIME__elasticsearch/arkime_users/_doc/admin" 2>/dev/null \
     | grep -q '"headerAuthEnabled":true'; then
  echo "admin user still has #1021's pre-fix headerAuthEnabled=true -- repairing with a real password"
  /opt/arkime/bin/arkime_add_user.sh admin "Admin" \
    "${ARKIME_ADMIN_PASSWORD:?ARKIME_ADMIN_PASSWORD is required}" --admin \
    || echo "warning: could not repair the pre-#1021 admin user"
fi
mkdir -p /markers && touch /markers/arkime-init.done
