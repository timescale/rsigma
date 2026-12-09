mkdir -p /var/lib/nats /var/log
setsid nats-server -js -sd /var/lib/nats -a 127.0.0.1 -p 4222 < /dev/null > /var/log/nats-server.log 2>&1 &
i=0
until nc -z 127.0.0.1 4222; do
  i=$((i + 1))
  [ "$i" -lt 50 ] || { cat /var/log/nats-server.log >&2; exit 1; }
  sleep 0.2
done
