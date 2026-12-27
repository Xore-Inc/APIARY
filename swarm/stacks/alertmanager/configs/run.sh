#!/bin/sh
# Writes the Alertmanager configuration and starts it (APIARY#4477). Without a
# mail server in ALERT_SMTP_SMARTHOST the alerts are taken and held, and no
# mail is sent. Who gets the mail is not set here: the backend sends it with
# each alert (the mail_to annotation, from the dashboard's settings).
set -eu

config=/tmp/alertmanager.yml

# A value goes into the file between single quotes; one that could end the
# quoting is refused.
quoted() {
  case $1 in
    *"'"* | *'
'*)
      echo "alertmanager: a mail setting holds a quote or a line break" >&2
      exit 1
      ;;
  esac
  printf "'%s'" "$1"
}

cat >"$config" <<'YAML'
route:
  receiver: operators
  group_by: [alertname, feed]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 12h
templates:
  - /etc/alertmanager/mail.tmpl
receivers:
  - name: operators
YAML

if [ -n "${ALERT_SMTP_SMARTHOST:-}" ]; then
  [ -n "${ALERT_SMTP_FROM:-}" ] || {
    echo "alertmanager: ALERT_SMTP_FROM is needed with ALERT_SMTP_SMARTHOST" >&2
    exit 1
  }
  {
    cat <<'YAML'
    email_configs:
      - to: '{{ .CommonAnnotations.mail_to }}'
        send_resolved: true
        # Text only: the built-in HTML part links back to this service.
        html: ''
        text: '{{ template "apiary.text" . }}'
        headers:
          Subject: '{{ template "apiary.subject" . }}'
YAML
    printf '        require_tls: %s\n' "$([ "${ALERT_SMTP_REQUIRE_TLS:-true}" = false ] && echo false || echo true)"
    # One assignment each: a refused value stops the script there. Inside the
    # argument list of printf it would only be left empty.
    value=$(quoted "$ALERT_SMTP_SMARTHOST")
    printf '        smarthost: %s\n' "$value"
    value=$(quoted "$ALERT_SMTP_FROM")
    printf '        from: %s\n' "$value"
    value=$(quoted "${ALERT_SMTP_HELLO:-localhost}")
    printf '        hello: %s\n' "$value"
    if [ -n "${ALERT_SMTP_USERNAME:-}" ]; then
      value=$(quoted "$ALERT_SMTP_USERNAME")
      printf '        auth_username: %s\n' "$value"
      value=$(quoted "${ALERT_SMTP_PASSWORD_FILE:-/run/secrets/alert_smtp_password}")
      printf '        auth_password_file: %s\n' "$value"
    fi
  } >>"$config"
fi

# A broken file fails the task, and swarm rolls back to the one before.
amtool check-config "$config" >/dev/null

exec /bin/alertmanager \
  --config.file="$config" \
  --storage.path=/alertmanager \
  --web.listen-address=:9093 \
  --web.external-url=http://alertmanager:9093 \
  --cluster.listen-address=
