# Runs once in a freshly booted machine. The guest programs are an erofs
# image on the first disk, read from the host as the guest touches it, and
# the docs scenarios are a read-only host mount at /mnt/scenarios. The
# programs run from the image, so guest memory holds only the parts that run.
set -e
mkdir -p /opt/sandbox
mount -t erofs -o ro /dev/wda /opt/sandbox
for f in /opt/sandbox/*; do
  ln -sf "$f" "/usr/bin/${f##*/}"
done
ln -sf /usr/bin/bash /bin/bash

mkdir -p /etc/bash_completion.d /root/.local/share/bash-completion/completions /root/.config/fish/completions /root/.zfunc
rsigma completions bash > /etc/bash_completion.d/rsigma

cat > /usr/bin/scenario <<'EOF'
#!/bin/sh
# scenario NAME: set up a docs page's workspace in ~/NAME, once: the shared
# base files, then the scenario's own, then this machine's setup scripts.
set -e
name=$1
root=/mnt/scenarios
[ -n "$name" ] && [ "$name" != base ] && [ -d "$root/$name" ] || { echo "scenario: no scenario named $name" >&2; exit 2; }
dir=$HOME/$name
[ -d "$dir" ] && exit 0
mkdir -p "$dir"
for layer in base "$name"; do
  [ -d "$root/$layer/files" ] && cp -r "$root/$layer/files/." "$dir/"
done
for layer in base "$name"; do
  setup="$root/$layer/setup.$(hostname).sh"
  [ -f "$setup" ] && (cd "$dir" && sh -e "$setup")
done
exit 0
EOF
chmod 755 /usr/bin/scenario

cat > /usr/bin/loggen <<'EOF'
#!/bin/sh
# loggen [-r RATE] [-n COUNT] [-t TARGET] [FILE]: send FILE's lines (default
# events.ndjson) at RATE events a second (default 1), COUNT events in all
# (default one pass over FILE), to TARGET (default http://soc:9090):
#   http://HOST:PORT    POST each event to the daemon's /api/v1/events,
#                       retrying until it is accepted
#   nats://HOST:PORT/S  publish each event to NATS subject S
set -e
rate=1 count= target=http://soc:9090
while getopts r:n:t: opt; do
  case $opt in
    r) rate=$OPTARG ;;
    n) count=$OPTARG ;;
    t) target=$OPTARG ;;
    *) echo "usage: loggen [-r RATE] [-n COUNT] [-t TARGET] [FILE]" >&2; exit 2 ;;
  esac
done
shift $((OPTIND - 1))
file=${1:-events.ndjson}
[ -s "$file" ] || { echo "loggen: $file is empty or missing" >&2; exit 2; }
[ -n "$count" ] || count=$(grep -c . "$file")
interval=$(awk "BEGIN { print 1 / $rate }")

events() {
  sent=0
  while [ "$sent" -lt "$count" ]; do
    while IFS= read -r line && [ "$sent" -lt "$count" ]; do
      [ -n "$line" ] || continue
      printf '%s\n' "$line"
      sent=$((sent + 1))
    done < "$file"
  done
}

case $target in
  http://*)
    url=${target%/}/api/v1/events
    hostport=${target#http://}
    hostport=${hostport%%/*}
    failing=
    events | while IFS= read -r line; do
      while :; do
        out=$(curl -s -o /dev/null -w '%{http_code} %{exitcode} %{errormsg}' -H 'Content-Type: application/x-ndjson' --data-binary "$line" "$url") || :
        code=${out%% *}
        rest=${out#* }
        rc=${rest%% *}
        case $rc:$code in 0:2??) break ;; esac
        if [ "$rc:$code" != "$failing" ]; then
          if [ "$rc" -ne 0 ]; then echo "curl: ($rc) ${rest#* }" >&2; else echo "loggen: $url answered HTTP $code" >&2; fi
          [ "$rc" -ne 7 ] || echo "loggen: no daemon is listening on $hostport; a daemon listens only on 127.0.0.1 unless started with --api-addr 0.0.0.0:PORT" >&2
          [ "$code" != 401 ] || echo "loggen: the daemon wants a bearer token; start it with --allow-unauthenticated" >&2
          [ "$code" != 403 ] || echo "loggen: the daemon refused the Host header ${hostport%:*}; add it to daemon.api.allowed_hosts in the daemon's config, or target soc, rsigma.internal, daemon.internal, or 10.0.0.10" >&2
          echo "loggen: retrying every second" >&2
          failing=$rc:$code
        fi
        sleep 1
      done
      [ -z "$failing" ] || { echo "loggen: $hostport accepts events again" >&2; failing=; }
      sleep "$interval"
    done ;;
  nats://*)
    hostport=${target#nats://}
    subject=${hostport#*/}
    hostport=${hostport%%/*}
    [ "$subject" != "$hostport" ] && [ -n "$subject" ] || { echo "loggen: name a subject, as in nats://nats.internal:4222/events.app" >&2; exit 2; }
    {
      printf 'CONNECT {"verbose":false}\r\n'
      events | while IFS= read -r line; do
        printf 'PUB %s %s\r\n%s\r\n' "$subject" "$(printf %s "$line" | wc -c)" "$line"
        sleep "$interval"
      done
      printf 'PING\r\n'
      sleep 1
    } | nc "${hostport%:*}" "${hostport##*:}" > /dev/null ;;
  *) echo "loggen: TARGET must start with http:// or nats://" >&2; exit 2 ;;
esac
echo "loggen: sent $count events to $target" >&2
EOF
chmod 755 /usr/bin/loggen

# The lab network is private to the browser tab, so a daemon on soc may
# serve plaintext without a token to endpoint, under the lab's host names.
mkdir -p /root/.config/rsigma
cat > /root/.config/rsigma/config.yaml <<'EOF'
daemon:
  api:
    allow_unauthenticated: true
    allowed_hosts: [soc, rsigma.internal, daemon.internal, 10.0.0.10]
    tls:
      allow_plaintext: true
EOF

cat > /root/.bashrc <<'EOF'
. /etc/bash_completion.d/rsigma
bind 'set show-all-if-ambiguous on'
bind 'set completion-ignore-case on'
PS1='\w \$ '
EOF
