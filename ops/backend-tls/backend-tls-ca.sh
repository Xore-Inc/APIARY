#!/bin/sh
# backend-tls-ca.sh: the private CA for the backend's mutual-TLS listeners
# (#3577, transport decision on #3870). Runbook: apiary-backend's docs/BACKEND-TLS.md.
#
# Runs as root on the homeserver. The CA key never leaves CA_DIR: it is not
# mounted into a container, copied to another host or committed. Leaf keys
# are written with umask 077 and never printed; this script prints names,
# serials, fingerprints and dates only.
#
#   backend-tls-ca.sh init
#   backend-tls-ca.sh server NAME SAN [SAN...]   SAN = IP:a.b.c.d | DNS:name
#   backend-tls-ca.sh client DEPLOY
#   backend-tls-ca.sh revoke SERIAL
#   backend-tls-ca.sh crl
#   backend-tls-ca.sh status
#
# server: EKU serverAuth only, the exact SANs the dashboards dial. Written to
#   SERVER_DIR/NAME.crt (0644) and NAME.key (0400, owned by SERVER_UID, the
#   backend container's user), plus SERVER_DIR/client-ca.crt (the CA the
#   backend checks client certificates against).
# client: EKU clientAuth only, CN dashboard:DEPLOY. Written to
#   CA_DIR/issued/DEPLOY/{client.crt,client.key,ca.crt} (0600) for the
#   operator to move to that dashboard's secrets directory (stdin over SSH).
# revoke/crl: revokes by serial and rewrites SERVER_DIR/client-ca.crl, the
#   backend's TLS_CLIENT_CRL_FILE. The backend reads it at start.
set -eu
umask 077

ca_dir=${CA_DIR:-/etc/apiary/backend-tls-ca}
server_dir=${SERVER_DIR:-/etc/apiary/backend-tls}
server_uid=${SERVER_UID-65534}
leaf_days=${LEAF_DAYS:-90}
ca_days=${CA_DAYS:-1826}
crl_days=${CRL_DAYS:-3650}
renew_days=${RENEW_DAYS:-30}

usage() {
  sed -n '2,25p' "$0" >&2
  exit 2
}

need_ca() {
  if [ ! -s "$ca_dir/ca.key" ] || [ ! -s "$ca_dir/ca.crt" ]; then
    echo "no CA in $ca_dir; run init first" >&2
    exit 1
  fi
}

fingerprint() {
  openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g' | cut -c1-16 | tr 'A-F' 'a-f'
}

describe() {
  printf '%s serial=%s fingerprint=%s expires=%s\n' "$2" \
    "$(openssl x509 -in "$1" -noout -serial | sed 's/serial=//')" \
    "$(fingerprint "$1")" "$(openssl x509 -in "$1" -noout -enddate | sed 's/notAfter=//')"
}

write_config() {
  cat >"$ca_dir/openssl.cnf" <<EOF
[ ca ]
default_ca = apiary_backend_tls

[ apiary_backend_tls ]
dir = $ca_dir
database = \$dir/index.txt
new_certs_dir = \$dir/certs
certificate = \$dir/ca.crt
private_key = \$dir/ca.key
serial = \$dir/serial
crlnumber = \$dir/crlnumber
default_md = sha256
default_days = $leaf_days
default_crl_days = $crl_days
policy = cn_only
copy_extensions = none
unique_subject = no

[ cn_only ]
commonName = supplied
EOF
}

# sign KIND CN EXT_FILE OUT_PREFIX: a fresh P-256 key and a certificate
# signed by the CA with the extensions in EXT_FILE.
sign() {
  csr=$(mktemp "$ca_dir/tmp.XXXXXX")
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$4.key" 2>/dev/null
  openssl req -new -key "$4.key" -subj "/CN=$2" -out "$csr"
  openssl ca -batch -notext -config "$ca_dir/openssl.cnf" -days "$leaf_days" \
    -extfile "$3" -extensions ext -in "$csr" -out "$4.crt" 2>/dev/null
  rm -f "$csr" "$3"
}

ext_file() {
  f=$(mktemp "$ca_dir/ext.XXXXXX")
  {
    echo '[ ext ]'
    echo 'basicConstraints = critical,CA:FALSE'
    echo 'keyUsage = critical,digitalSignature'
    echo "extendedKeyUsage = $1"
    echo 'subjectKeyIdentifier = hash'
    echo 'authorityKeyIdentifier = keyid'
    [ -z "${2:-}" ] || echo "subjectAltName = $2"
  } >"$f"
  echo "$f"
}

valid_name() {
  case "$1" in '' | *[!a-z0-9-]*)
    echo "invalid name: $1 (lowercase letters, digits, -)" >&2
    exit 2
    ;;
  esac
}

[ "$#" -ge 1 ] || usage
cmd=$1
shift
case "$cmd" in
  init)
    [ ! -e "$ca_dir/ca.key" ] || {
      echo "a CA already exists in $ca_dir; refusing to replace it" >&2
      exit 1
    }
    mkdir -p "$ca_dir/certs" "$ca_dir/issued"
    chmod 0700 "$ca_dir"
    : >"$ca_dir/index.txt"
    openssl rand -hex 16 >"$ca_dir/serial"
    echo 1000 >"$ca_dir/crlnumber"
    write_config
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$ca_dir/ca.key" 2>/dev/null
    chmod 0600 "$ca_dir/ca.key"
    openssl req -x509 -new -key "$ca_dir/ca.key" -days "$ca_days" -sha256 \
      -subj "/CN=APIARY backend TLS CA $(date -u +%Y%m%d)" \
      -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
      -addext 'keyUsage=critical,keyCertSign,cRLSign' \
      -addext 'subjectKeyIdentifier=hash' \
      -out "$ca_dir/ca.crt"
    chmod 0644 "$ca_dir/ca.crt"
    describe "$ca_dir/ca.crt" "ca"
    ;;
  server)
    [ "$#" -ge 2 ] || usage
    need_ca
    name=$1
    shift
    valid_name "$name"
    san=
    for s in "$@"; do
      case "$s" in IP:* | DNS:*) ;; *)
        echo "invalid SAN: $s (IP:... or DNS:...)" >&2
        exit 2
        ;;
      esac
      san=${san:+$san,}$s
    done
    mkdir -p "$server_dir"
    chmod 0755 "$server_dir"
    tmp=$(mktemp -d "$ca_dir/new.XXXXXX")
    sign server "backend:$name" "$(ext_file serverAuth "$san")" "$tmp/$name"
    install -m 0644 "$tmp/$name.crt" "$server_dir/$name.crt.new"
    install -m 0400 "$tmp/$name.key" "$server_dir/$name.key.new"
    [ -z "$server_uid" ] || chown "$server_uid" "$server_dir/$name.key.new"
    mv -f "$server_dir/$name.crt.new" "$server_dir/$name.crt"
    mv -f "$server_dir/$name.key.new" "$server_dir/$name.key"
    install -m 0644 "$ca_dir/ca.crt" "$server_dir/client-ca.crt"
    rm -rf "$tmp"
    describe "$server_dir/$name.crt" "server:$name"
    ;;
  client)
    [ "$#" -eq 1 ] || usage
    need_ca
    valid_name "$1"
    out=$ca_dir/issued/$1
    mkdir -p "$out"
    chmod 0700 "$out"
    sign client "dashboard:$1" "$(ext_file clientAuth)" "$out/client"
    install -m 0600 "$ca_dir/ca.crt" "$out/ca.crt"
    chmod 0600 "$out/client.crt" "$out/client.key"
    describe "$out/client.crt" "client:$1"
    echo "files: $out/{client.crt,client.key,ca.crt}; move them to the dashboard host, then delete client.key here"
    ;;
  revoke)
    [ "$#" -eq 1 ] || usage
    need_ca
    case "$1" in '' | *[!0-9A-Fa-f]*)
      echo "invalid serial: $1" >&2
      exit 2
      ;;
    esac
    serial=$(echo "$1" | tr 'a-f' 'A-F')
    cert=$ca_dir/certs/$serial.pem
    [ -f "$cert" ] || {
      echo "no issued certificate with serial $serial" >&2
      exit 1
    }
    openssl ca -batch -config "$ca_dir/openssl.cnf" -revoke "$cert" 2>/dev/null
    echo "revoked serial=$serial"
    "$0" crl
    ;;
  crl)
    need_ca
    mkdir -p "$server_dir"
    openssl ca -batch -config "$ca_dir/openssl.cnf" -gencrl -out "$ca_dir/crl.pem" 2>/dev/null
    install -m 0644 "$ca_dir/crl.pem" "$server_dir/client-ca.crl"
    echo "crl: $(grep -c '^R' "$ca_dir/index.txt" || true) revoked; restart the backend services to load it"
    ;;
  status)
    need_ca
    describe "$ca_dir/ca.crt" "ca"
    now=$(date -u +%s)
    for cert in "$ca_dir"/certs/*.pem; do
      [ -f "$cert" ] || continue
      serial=$(basename "$cert" .pem)
      state=$(awk -F '\t' -v s="$serial" '$4 == s { print $1 }' "$ca_dir/index.txt")
      end=$(date -u -d "$(openssl x509 -in "$cert" -noout -enddate | sed 's/notAfter=//')" +%s)
      days=$(((end - now) / 86400))
      flag=
      [ "$state" = V ] && [ "$days" -lt "$renew_days" ] && flag=' RENEW'
      printf '%s %s %s days_left=%s%s\n' "$state" "$serial" \
        "$(openssl x509 -in "$cert" -noout -subject | sed 's/.*CN *= *//')" "$days" "$flag"
    done
    ;;
  *) usage ;;
esac
