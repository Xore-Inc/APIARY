set -x
# #787: found live during the actual homeserver reinstall
# (2026-08-09) -- this command used to be a YAML folded (`>`)
# scalar with shell backslash-newline continuations for the long
# mkdir/chown lines. YAML folding and shell line-continuation
# don't compose the way they look on the page: some of the
# "continued" lines ended up as extra-indented literal blocks
# instead of being joined, which silently dropped the
# `chown -R 2000:2000 /logs/cowrie` line entirely and mangled the
# conpot chown into `sh: line 10: /logs/conpot-s7-1500: Permission
# denied` (the shell tried to *execute* that path as a command).
# Confirmed live: cowrie's SSH factory then crashed with
# `PermissionError` writing its host key (lib-cowrie stayed
# root-owned), and every conpot variant past the break point got
# the same treatment. Rewritten as a literal (`|`) block with one
# full command per physical line -- no folding ambiguity, no
# backslash continuations, every line does exactly what it shows.
rm -f /markers/log-init.done
mkdir -p /logs/cowrie/downloads /logs/cowrie/tty /logs/cowrie/lib-cowrie /logs/conpot /logs/conpot-s7-1200 /logs/conpot-s7-1500 /logs/conpot-iec104 /logs/conpot-guardian /logs/conpot-kamstrup /logs/api-honeypot /logs/dionaea /logs/multipot /logs/http-honeypot /logs/tanner /logs/snare /logs/dnp3 /logs/dicompot /logs/dns-honeypot /logs/citrix-honeypot /logs/cisco-asa-honeypot /logs/sonicwall-sma-honeypot /logs/rdp-honeypot /logs/tftp-relay /logs/endlessh /logs/beelzebub /logs/hellpot /logs/elasticpot /logs/galah /logs/sentrypeer /logs/mailoney/mail /logs/canarytokens/frontend /logs/canarytokens/switchboard /logs/suricata/pcap /logs/portbridge /logs/arkime-raw /logs/zeek /logs/zeek-proxy /logs/zeek-proxy-extract /logs/zeek-extract /logs/huginn /logs/traefik /logs/dashboard-backend /logs/dashboard-backend-mounted /logs/dashboard-bff
# -R on /logs/cowrie specifically: mkdir -p above just created
# downloads/, tty/, and lib-cowrie/ as this container's own root
# user, and a bare (non-recursive) chown of the parent only touches
# /logs/cowrie itself, leaving those subdirectories root-owned --
# which is exactly what silently broke downloads/tty on every fresh
# install until now (cowrie runs as uid 2000 and got
# PermissionError writing to either, found live testing #612/#638's
# TTY persistence), and would have done the same to lib-cowrie
# (#239's read_only pass -- SSH host keys, uuid, auth_random.json)
# had it been added non-recursively.
# #1374: every path is recursive now even when it is otherwise flat.
# A deploy-runner ownership drift affected the already-existing log
# files, not only their parent directories; repairing just the parent
# left every restarted sensor unable to reopen its own file.
chown -R 2000:2000 /logs/cowrie
chown -R 2000:2000 /logs/conpot /logs/conpot-s7-1200 /logs/conpot-s7-1500 /logs/conpot-iec104 /logs/conpot-guardian /logs/conpot-kamstrup
chown -R 1000:1000 /logs/dionaea
chown -R 65534:65534 /logs/multipot /logs/http-honeypot /logs/api-honeypot /logs/tanner /logs/snare /logs/dnp3 /logs/dicompot /logs/dns-honeypot /logs/citrix-honeypot /logs/cisco-asa-honeypot /logs/sonicwall-sma-honeypot /logs/rdp-honeypot /logs/tftp-relay /logs/endlessh /logs/beelzebub /logs/hellpot /logs/elasticpot /logs/galah /logs/mailoney /logs/canarytokens
# sentrypeer/Dockerfile's own non-root user is uid 2000 (matching
# upstream's own Dockerfile choice), same numeric uid cowrie/conpot
# happen to use for unrelated reasons -- not a real collision, just
# a directory-specific chown like every line above.
chown -R 2000:2000 /logs/sentrypeer
# SNARE checks both paths before/while dropping from root-without-
# CAP_DAC_OVERRIDE to nobody. Both identities therefore need an
# actual write permission; ownership alone cannot satisfy both.
chown -R 65534:65534 /snare-pages
chmod o+w /logs/snare /snare-pages
# Arkime capture/viewer run as nobody (uid 65534) inside the official image
chown 65534:65534 /logs/suricata/pcap || true
# pcap-sync's raw output is consumed by Arkime's systemd-network
# runtime identity (uid/gid 998 in the deployed image).
chown -R 998:998 /logs/arkime-raw
# #1972 serving-tier app logs. backend-service and
# backend-service-mounted run as `USER nobody` (uid 65534, their
# Dockerfile's final stage); the dashboard (apiary-dashboard) runs as
# `bun` (uid 1000). Without these chowns the writers'
# first append fails with EACCES -- docker auto-creates a missing
# bind host dir root-owned before this step would ever see it.
chown -R 65534:65534 /logs/dashboard-backend /logs/dashboard-backend-mounted
chown -R 1000:1000 /logs/dashboard-bff
chmod 755 /logs
mkdir -p /snapshots
chown 1000:1000 /snapshots
mkdir -p /yara-results
chown 0:0 /yara-results && chmod 700 /yara-results
mkdir -p /markers && touch /markers/log-init.done
