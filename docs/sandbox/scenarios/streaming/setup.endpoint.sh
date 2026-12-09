mkdir -p /var/lib/nats /var/log /etc/nats
cp /mnt/tls/server.crt /mnt/tls/server.key /etc/nats/
rm -rf tls
cat > /etc/nats/nats.conf <<'CONF'
listen: 0.0.0.0:4222
jetstream { store_dir: /var/lib/nats }
tls {
  cert_file: /etc/nats/server.crt
  key_file: /etc/nats/server.key
}
allow_non_tls: true
CONF
setsid nats-server -c /etc/nats/nats.conf < /dev/null > /var/log/nats-server.log 2>&1 &
i=0
until nc -z 127.0.0.1 4222; do
  i=$((i + 1))
  [ "$i" -lt 50 ] || { cat /var/log/nats-server.log >&2; exit 1; }
  sleep 0.2
done
