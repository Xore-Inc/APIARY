#!/bin/sh
# home-uplink-share.sh: one ceiling for what services without an end to their
# answer send into the tunnel, all of them together.
#
# The answers leave this host through the WireGuard hub interface and then
# through the line's upload. A limit on the other side of the tunnel only holds
# them back once the bytes have crossed, so the ceiling is here, on the sending
# side. Every port in the list shares one class of the interface's queue; the
# flows inside it get equal shares (fq_codel), so new and short ones are not
# behind long ones. Traffic of every other port does not pass the class.
#
# List: `rate KBIT` once (kilobits per second for all listed ports together,
# counted with the tunnel's own overhead per packet), then `tcp PORT` rows: the
# port as published on this host. A new endless service is one more row.
#
# The queue belongs to the interface and goes with it: the unit is bound to the
# interface's device and applies the list again when the interface comes back.
#
# Usage (root): home-uplink-share.sh apply|check LIST | rollback | status
set -eu
dev=${HUB_IF:-wg0}
handle=1:
# Outer IPv4, UDP and WireGuard headers of one packet.
overhead=60

usage() {
  echo 'usage: home-uplink-share.sh apply|check LIST | rollback | status' >&2
  exit 2
}

# LIST: print "rate N" and "port N" rows, or fail without printing a part.
read_list() {
  awk '
    function bad(why) { print "line " NR ": " why > "/dev/stderr"; failed = 1; exit 2 }
    { sub(/#.*/, "") }
    NF == 0 { next }
    NF != 2 || $2 !~ /^[0-9]+$/ { bad("expected `rate KBIT` or `tcp PORT`") }
    $1 == "rate" {
      if (rate) bad("a second rate")
      if ($2 < 100 || $2 > 1000000) bad("rate outside 100 to 1000000 kbit/s")
      rate = $2; next
    }
    $1 == "tcp" {
      if ($2 < 1 || $2 > 65535) bad("no such port")
      if (!seen[$2 + 0]++) ports[++n] = $2 + 0
      next
    }
    { bad("expected `rate KBIT` or `tcp PORT`") }
    END {
      if (failed) exit 2
      if (!rate || !n) { print "the list needs one rate and at least one port" > "/dev/stderr"; exit 2 }
      print "rate", rate
      for (i = 1; i <= n; i++) print "port", ports[i]
    }' "$1"
}

root_qdisc() { tc qdisc show dev "$dev" root | awk '{print $2, $3; exit}'; }

remove() {
  case "$(root_qdisc)" in "htb $handle") tc qdisc del dev "$dev" root ;; esac
}

[ "$#" -ge 1 ] || usage
case "$1" in
  apply | check)
    { [ "$#" -eq 2 ] && [ -r "$2" ]; } || usage
    rows=$(read_list "$2")
    [ "$1" = apply ] || exit 0
    case "$(root_qdisc)" in
      '' | noqueue* | "htb $handle") ;;
      *)
        echo "$dev already has a queue of somebody else: $(root_qdisc)" >&2
        exit 1
        ;;
    esac
    remove
    # All or nothing: a half-built queue would look like a limit.
    trap 'remove' EXIT
    # Packets of no class go out directly.
    tc qdisc add dev "$dev" root handle "$handle" htb default 0
    echo "$rows" | while read -r what value; do
      case "$what" in
        rate)
          tc class add dev "$dev" parent "$handle" classid 1:10 htb \
            rate "${value}kbit" ceil "${value}kbit" burst 64k cburst 64k overhead "$overhead"
          tc qdisc add dev "$dev" parent 1:10 handle 10: fq_codel
          ;;
        port)
          tc filter add dev "$dev" parent "$handle" protocol ip prio 10 \
            flower ip_proto tcp src_port "$value" classid 1:10
          ;;
      esac
    done
    trap - EXIT
    ;;
  rollback) remove ;;
  status)
    tc -s class show dev "$dev"
    tc filter show dev "$dev"
    ;;
  *) usage ;;
esac
