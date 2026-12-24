#!/usr/bin/env bash
# Give one CI runner account a container engine of its own (#5184).
#
# The CI jobs build images and start containers. Each runner account does that
# with a rootless Docker daemon that runs as the account itself, so a job sees
# its own images, containers and networks, and nothing of the host's daemon.
# The deployment runner is the only one that works with the host's daemon
# (install-deploy-runner.sh).
#
# What it sets up, idempotently, as root:
#   - a subordinate id range for the account (/etc/subuid, /etc/subgid);
#   - /etc/systemd/user/ci-docker.service, root-owned, which starts only in the
#     user managers of these accounts, and those start at boot (linger);
#   - the engine's data under /var/lib/github-runner-data/<account>/docker, on
#     the same volume as the account's other caches;
#   - a range of published ports of its own (ci-dockerd.sh), because the engines
#     of one host cannot see which ports the others use;
#   - with --unit NAME: DOCKER_HOST for the runner service, which waits for the
#     engine before it takes a job. The service has to be restarted to use it.
#
#   sudo provision-rootless-docker.sh ACCOUNT [--unit RUNNER.service]
#   sudo provision-rootless-docker.sh ACCOUNT --remove [--unit RUNNER.service]
#
# --remove undoes the runner's drop-in and stops the engine; the data stays.
#
# Pulls go through the Docker Hub cache of this host (swarm/stacks/ci-mirror-*)
# when it answers; override with CI_DOCKER_MIRROR=http://host:port ("" = none).
set -euo pipefail

usage() {
  echo "usage: $0 ACCOUNT [--unit RUNNER.service] [--remove]" >&2
  exit 2
}

[[ $# -ge 1 ]] || usage
account="$1"
shift
unit=""
remove=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --unit)
      [[ $# -ge 2 ]] || usage
      unit="$2"
      shift 2
      ;;
    --remove)
      remove=1
      shift
      ;;
    *) usage ;;
  esac
done

[[ "$account" =~ ^github-ci-runner(-[2-9])?$ ]] || {
  echo "$account is not a CI runner account (github-ci-runner, -2 to -9)" >&2
  exit 1
}
[[ -z "$unit" || "$unit" =~ ^actions\.runner\.[A-Za-z0-9._-]+\.service$ ]] || {
  echo "$unit is not a runner service" >&2
  exit 1
}
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2
  exit 1
}

here="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
uid="$(id -u "$account")"
data=/var/lib/github-runner-data/$account/docker
socket=/run/user/$uid/docker.sock
dropin=/etc/systemd/system/$unit.d/container-engine.conf

if [[ -n "$remove" ]]; then
  [[ -z "$unit" ]] || rm -f "$dropin"
  rm -f "/etc/systemd/user/ci-docker.service.d/$account.conf"
  systemctl --user -M "$account@" stop ci-docker.service || true
  loginctl disable-linger "$account"
  systemctl daemon-reload
  echo "engine of $account stopped; its data is still in $data"
  exit 0
fi

for tool in dockerd-rootless.sh rootlesskit newuidmap; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "$tool is missing (packages: docker-ce-rootless-extras, shadow-utils)" >&2
    exit 1
  }
done

# 65536 ids per account, after the highest range either file already has.
if ! grep -q "^$account:" /etc/subuid || ! grep -q "^$account:" /etc/subgid; then
  start="$(awk -F: 'BEGIN {m = 524288} $2 + $3 > m {m = $2 + $3} END {print m}' /etc/subuid /etc/subgid)"
  range="$start-$((start + 65535))"
  grep -q "^$account:" /etc/subuid || usermod --add-subuids "$range" "$account"
  grep -q "^$account:" /etc/subgid || usermod --add-subgids "$range" "$account"
  echo "subordinate ids of $account: $range"
fi

install -d -m 0755 /var/lib/github-runner-data
install -d -m 0755 -o "$account" -g "$account" "$(dirname "$data")"
install -d -m 0710 -o "$account" -g "$account" "$data"

mirror="${CI_DOCKER_MIRROR-http://172.16.0.1:15555}"
if [[ -n "$mirror" ]] && ! curl -fsS -o /dev/null --max-time 10 "$mirror/v2/"; then
  echo "registry mirror $mirror does not answer; the engine pulls from Docker Hub" >&2
  mirror=""
fi
install -d -m 0755 /etc/apiary-ci
# Its own address ranges: the default ones are the host's docker0 and bridges,
# which a container may have to reach (the mirror, boot-smoke-image.sh's stub).
cat >"/etc/apiary-ci/docker-$account.json" <<EOF
{
  "data-root": "$data",
  "bip": "10.201.0.1/24",
  "default-address-pools": [{ "base": "10.202.0.0/16", "size": 24 }],
  "log-driver": "json-file",
  "log-opts": { "max-size": "20m", "max-file": "2" },
  "builder": { "gc": { "enabled": true, "defaultKeepStorage": "20GB" } },
  "registry-mirrors": [${mirror:+\"$mirror\"}]
}
EOF

# Nothing of this is in the account's own home, which job-clean.sh empties.
cat >/etc/systemd/user/ci-docker.service <<'EOF'
[Unit]
Description=Rootless Docker engine of a CI runner account

[Service]
Type=notify
NotifyAccess=all
Environment=PATH=/usr/bin:/usr/sbin
# builtin publishes a port exactly on the address a test asks for (127.0.0.1);
# pasta's implicit driver opens it on every address of the host.
Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_NET=gvisor-tap-vsock
Environment=DOCKERD_ROOTLESS_ROOTLESSKIT_PORT_DRIVER=builtin
Environment=DOCKERD=/opt/github-ci-runner-helpers/ci-dockerd.sh
EnvironmentFile=/etc/apiary-ci/docker-%u.env
ExecStart=/usr/bin/dockerd-rootless.sh --config-file /etc/apiary-ci/docker-%u.json
ExecReload=/bin/kill -s HUP $MAINPID
TimeoutStartSec=120
Restart=always
RestartSec=3
LimitNOFILE=1048576
LimitNPROC=infinity
LimitCORE=0
TasksMax=infinity
Delegate=yes
KillMode=mixed

[Install]
WantedBy=default.target
EOF

install -d -m 0755 /etc/systemd/user/ci-docker.service.d /etc/systemd/user/default.target.wants
install -d -m 0755 -o root -g root /opt/github-ci-runner-helpers
install -m 0755 -o root -g root "$here/ci-dockerd.sh" /opt/github-ci-runner-helpers/ci-dockerd.sh
# Published ports: 500 per account, below the host's own range (32768 up) and
# above the ports the tests choose themselves.
number="${account#github-ci-runner}"
number="${number#-}"
first=$((27500 + 500 * ${number:-1}))
echo "CI_DOCKER_PORTS=$first $((first + 499))" >"/etc/apiary-ci/docker-$account.env"
cat >"/etc/systemd/user/ci-docker.service.d/$account.conf" <<EOF
[Unit]
ConditionUser=|$account
EOF
ln -sfn /etc/systemd/user/ci-docker.service /etc/systemd/user/default.target.wants/ci-docker.service

# Resource limits of containers (--memory, --cpus, --pids-limit) need the
# controllers in the account's slice.
install -d -m 0755 "/etc/systemd/system/user@$uid.service.d"
cat >"/etc/systemd/system/user@$uid.service.d/ci-docker.conf" <<'EOF'
[Service]
Delegate=cpu cpuset io memory pids
EOF
systemctl daemon-reload
loginctl enable-linger "$account"
systemctl start "user@$uid.service"
systemctl --user -M "$account@" daemon-reload
systemctl --user -M "$account@" restart ci-docker.service

runuser -u "$account" -- env DOCKER_HOST="unix://$socket" docker info \
  --format 'engine of '"$account"': {{.ServerVersion}} {{.Driver}} cgroup={{.CgroupDriver}} {{.SecurityOptions}} in {{.DockerRootDir}}'

if [[ -n "$unit" ]]; then
  install -d -m 0755 "$(dirname "$dropin")"
  cat >"$dropin" <<EOF
[Unit]
Wants=user@$uid.service
After=user@$uid.service

[Service]
Environment=DOCKER_HOST=unix://$socket
ExecStartPre=/usr/bin/timeout 180 /bin/sh -c 'until docker info >/dev/null 2>&1; do sleep 2; done'
EOF
  systemctl daemon-reload
  echo "$unit uses $socket from its next start"
fi
