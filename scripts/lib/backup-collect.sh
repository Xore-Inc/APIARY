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
#   owners_complete DIR  does the list name everything below DIR, and nothing else?
#   restore_owners DIR   as root, set them again on an unpacked copy; fails when
#                        something on the list is missing or can't be set
#   owners_restored DIR  is everything below DIR as the list says?
#
#   collect_sensor_settings STATE DEST    needs root on a Swarm manager
#
# A sensor can have private settings of this installation in a folder below STATE,
# which exists on that host only (#5355). Which folders those are comes from the
# definitions of the sensor-* stacks, also of a sensor that is scaled to 0:
# every folder below STATE one of them mounts read-only, but not init-markers,
# which all of them share. Copies them to DEST and writes their names to
# DEST.names. Fails, without a list, when the services can't be read.
#
#   collect_volumes DEST IMAGE VOLUME...
#
# One DEST/<volume>.tar.gz for each of the volumes this host has, made by tar in
# IMAGE, and their names in DEST.names. One that can't be archived leaves no file,
# so it's missing. Fails, without a list, when the volumes can't be read.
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

tree_owners() { (cd "$1" && find . -mindepth 1 ! -path ./owners.txt -printf '%m %U:%G %P\n'); }

list_owners() { tree_owners "$1" >"$1/owners.txt"; }

owners_complete() {
  [ -s "$1/owners.txt" ] || return 1
  # A name with a line break in it can't be restored from this list.
  ! LC_ALL=C grep -qavE '^[0-7]+ [0-9]+:[0-9]+ .' "$1/owners.txt" || return 1
  cmp -s <(tree_owners "$1" | cut -d ' ' -f 3- | LC_ALL=C sort) \
    <(cut -d ' ' -f 3- "$1/owners.txt" | LC_ALL=C sort)
}

restore_owners() {
  local line owner path failed=0
  while IFS= read -r line; do
    owner=${line#* }
    path=$1/${owner#* }
    owner=${owner%% *}
    if [ -L "$path" ]; then
      # A link has an owner, but no mode of its own to set.
      chown -h "$owner" "$path"
    else
      [ -e "$path" ] && chown "$owner" "$path" && chmod "${line%% *}" "$path"
    fi || failed=$((failed + 1))
  done <"$1/owners.txt"
  [ "$failed" -eq 0 ] || {
    echo "restore_owners: $failed entries of $1/owners.txt are missing or could not be set" >&2
    return 1
  }
}

owners_restored() {
  cmp -s <(tree_owners "$1" | LC_ALL=C sort) <(LC_ALL=C sort "$1/owners.txt")
}

collect_sensor_settings() {
  local state=$1 dest=$2 real services mounts stack type fixed path
  services=$(docker service ls -q) && [ -n "$services" ] || return 1
  # shellcheck disable=SC2086 # one id per line
  mounts=$(docker service inspect --format \
    '{{$stack := index .Spec.Labels "com.docker.stack.namespace"}}{{range .Spec.TaskTemplate.ContainerSpec.Mounts}}{{println $stack .Type .ReadOnly .Source}}{{end}}' \
    $services) || return 1
  real=$(readlink -f -- "$state") || return 1
  mkdir -p "$dest"
  while read -r stack type fixed path; do
    [[ $stack == sensor-* && $type == bind && $fixed == true ]] || continue
    case $path in "$real"/*) path=$state/${path#"$real"/} ;; esac
    case $path in
      "$state"/init-markers | "$state"/init-markers/*) ;;
      "$state"/?*) printf '%s\n' "${path#"$state"/}" ;;
    esac
  done <<<"$mounts" | sort -u >"$dest.names" || return 1
  while IFS= read -r path; do
    # Half a folder would count as the whole one.
    (cd "$state" && cp -a --parents -- "$path" "$dest/") || rm -rf -- "${dest:?}/$path"
  done <"$dest.names"
  echo "  sensor settings: $(find "$dest" -type f | wc -l) files for $(wc -l <"$dest.names") folders"
}

collect_volumes() {
  local dest=$1 image=$2 have volume
  shift 2
  mkdir -p "$dest"
  have=$(docker volume ls -q) || return 1
  : >"$dest.names"
  for volume in "$@"; do
    grep -qxF -- "$volume" <<<"$have" || {
      echo "  volume $volume: not on this host"
      continue
    }
    printf '%s\n' "$volume" >>"$dest.names"
    docker run --rm --network none -v "$volume:/source:ro" -v "$dest:/backup" "$image" \
      tar -C /source -czf "/backup/$volume.tar.gz" . || {
        echo "  volume $volume: FAILED" >&2
        rm -f -- "$dest/$volume.tar.gz"
      }
  done
  echo "  volumes: $(find "$dest" -type f | wc -l) archives for $(wc -l <"$dest.names") volumes"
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
