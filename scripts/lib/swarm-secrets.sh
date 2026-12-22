# shellcheck shell=bash
# swarm-secrets.sh: copy the values of the Swarm secrets that services on this
# node use into a folder, one file per secret (#5105).
#
# Docker never gives a secret's value back, so `docker secret` can't be backed
# up. A running task has it as a file, which root can read through /proc, also
# in images without a shell. Values only go into files, never on a command line
# or into the output.
#
#   collect_swarm_secrets DEST    needs root on a Swarm manager
#
# Prints how many it copied. A secret whose service has no running task on this
# node isn't copied; the caller compares with `docker secret ls`.

collect_swarm_secrets() {
  local dest=$1 task pid service file name path
  mkdir -p "$dest"
  chmod 700 "$dest"
  while read -r task service; do
    pid=$(docker inspect --format '{{.State.Pid}}' "$task" 2>/dev/null) || continue
    [ "${pid:-0}" -gt 0 ] || continue
    while read -r file name; do
      [ -n "$name" ] && [ ! -e "$dest/$name" ] || continue
      case $file in /*) path=$file ;; *) path=/run/secrets/$file ;; esac
      (umask 077 && cat -- "/proc/$pid/root$path" >"$dest/$name") 2>/dev/null || rm -f -- "$dest/$name"
    done < <(docker service inspect --format \
      '{{range .Spec.TaskTemplate.ContainerSpec.Secrets}}{{println .File.Name .SecretName}}{{end}}' "$service" 2>/dev/null)
  done < <(docker ps --filter label=com.docker.swarm.service.id \
    --format '{{.ID}} {{.Label "com.docker.swarm.service.id"}}')
  echo "  swarm secrets: $(find "$dest" -type f | wc -l) of $(docker secret ls -q | wc -l) copied"
}
