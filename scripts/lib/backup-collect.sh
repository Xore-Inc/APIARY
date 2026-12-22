# shellcheck shell=bash
# backup-collect.sh: what scripts/backup-essentials.sh needs on every host it
# collects on (#5105). Sourced on the backup host, sent along to the servers.
#
#   memory_dir SIZE      print a new private folder that lives in memory and is
#                        never swapped out. Secrets must not touch a disk
#                        unencrypted, and /tmp is on the disk on every host.
#   drop_memory_dir DIR  remove it again
#
#   list_owners DIR      write DIR/owners.txt: mode, owner and path of each file.
#                        The backup host unpacks as a normal user, which would
#                        lose the owners
#   restore_owners DIR   as root, set them again on an unpacked copy
#
#   collect_swarm_secrets DEST    needs root on a Swarm manager
#
# Docker never gives a secret's value back, so `docker secret` can't be backed
# up. A running task has it as a file, which root can read through /proc, also
# in images without a shell. Values only go from file to file: never on a
# command line, never into the output. Prints how many it copied. A secret whose
# service has no running task on this node isn't copied; the caller compares
# with `docker secret ls`.

as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo -n "$@"; fi; }

memory_dir() {
  local dir options
  options="noswap,nosuid,nodev,noexec,mode=0700,uid=$(id -u),gid=$(id -g),size=$1"
  dir=$(as_root mktemp -d /run/apiary-backup.XXXXXX) || return 1
  if ! as_root mount -t tmpfs -o "$options" apiary-backup "$dir"; then
    as_root rmdir "$dir"
    return 1
  fi
  printf '%s\n' "$dir"
}

drop_memory_dir() {
  as_root umount -l "$1" && as_root rmdir "$1"
}

list_owners() {
  (cd "$1" && find . -mindepth 1 ! -name owners.txt -printf '%m %U:%G %P\n' >owners.txt)
}

restore_owners() {
  local mode owner path
  while read -r mode owner path; do
    [ -e "$1/$path" ] && chown -h "$owner" "$1/$path" && chmod "$mode" "$1/$path"
  done <"$1/owners.txt"
}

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
