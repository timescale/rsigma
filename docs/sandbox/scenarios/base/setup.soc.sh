ln -s security.evtx Security.evtx
ln -s security.evtx 'Microsoft-Windows-Sysmon%4Operational.evtx'
ln -s security.evtx incident.evtx
ln -s security.evtx normal.evtx
ln -s pipelines/ecs.yml ecs.yml
ln -s sources.d/infra.yml infra-sources.yml
ln -s sources.d/threat-intel.yml threat-intel-sources.yml
mkdir -p corpus/malicious corpus/benign
cp incident.ndjson corpus/malicious/incident.ndjson
cp normal-day.ndjson corpus/benign/normal-day.ndjson
cp -r rules rules-with-filter
cp -r ci/corpus regression-events

rsigma rule backtest -r rules/ --corpus ci/corpus/ --expectations ci/expectations.yml --report backtest.json > /dev/null 2>&1
rsigma rule coverage -r rules/ --output-format json > coverage.json 2> /dev/null
rsigma engine eval -r rules/ -e @events.ndjson --observe-fields --observe-fields-report fields.json > /dev/null 2>&1
rsigma ruleset build linux_edge -o build/linux_edge > /dev/null 2>&1
rsigma rule lower rules/windows/ | jq '.rules[].metadata.custom_attributes["rsigma.pipeline_state"] = {"table": "proc"}' > rules.json
mkdir -p out
for rule in rules/windows/*.yml rules/windows/*/*.yml; do
  stem=${rule##*/}
  rsigma rule lower "$rule" > "out/${stem%.yml}.json"
done

mkdir -p /var/lib/rsigma/capture /var/log/rsigma
[ -f /var/log/syslog ] || cat > /var/log/syslog <<'EOF'
<38>Nov 29 10:03:05 ws-022 sshd[812]: Accepted publickey for bob from 203.0.113.7 port 51234 ssh2
<86>Nov 29 10:03:09 ws-022 sudo: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/whoami
EOF
[ -f /var/log/app.json ] || head -3 events.ndjson > /var/log/app.json

if [ ! -d /etc/rsigma/tls ]; then
  mkdir -p /etc/rsigma/tls
  cp /mnt/tls/ca.pem /mnt/tls/server.crt /mnt/tls/server.key /mnt/tls/client.pem /mnt/tls/client.key /etc/rsigma/tls/
  cp /mnt/tls/ca.pem /etc/rsigma/tls/agents-ca.crt
  cp /mnt/tls/ca.pem /etc/rsigma/tls/clients-ca.crt
  cp /mnt/tls/client.pem /etc/rsigma/client.pem
  cp /mnt/tls/client.key /etc/rsigma/client-key.pem
  cp tls/nats.creds /etc/rsigma/nats.creds
  cp /mnt/tls/ca.pem /etc/rsigma/nats-ca.pem
  mkdir -p /etc/ssl/certs
  cat /mnt/tls/ca.pem >> /etc/ssl/certs/ca-certificates.crt
fi
rm -rf tls

[ -d /etc/rsigma/rules ] && exit 0
mkdir -p /etc/rsigma/pipelines /etc/rsigma/webhooks
cp -r rules /etc/rsigma/rules
cp pipelines/ecs.yml /etc/rsigma/pipelines/ecs.yml
cp pipelines/03-org-overrides.yml /etc/rsigma/pipelines/org-overrides.yml
cat > /etc/rsigma/pipelines/okta.yml <<'EOF'
name: okta
priority: 20

transformations:
  - id: okta_fields
    type: field_name_mapping
    mapping:
      eventType: event.action
    rule_conditions:
      - type: logsource
        product: okta
EOF
cat > /etc/rsigma/config.yaml <<'EOF'
daemon:
  rules: /etc/rsigma/rules
EOF
cat > /etc/rsigma/rsigma.yaml <<'EOF'
daemon:
  rules: /etc/rsigma/rules
  pipelines:
    - /etc/rsigma/pipelines/ecs.yml
  input:
    source: http
  api:
    addr: 127.0.0.1:9090
EOF
cat > /etc/rsigma/lint.yml <<'EOF'
severity_overrides:
  title_too_long: info
EOF
cat > /etc/rsigma/webhooks/slack.yaml <<'EOF'
webhooks:
  - id: slack-critical
    kind: detection
    url: https://hooks.slack.com/services/T000/B000/XXXX
    method: POST
    headers:
      Content-Type: application/json
EOF
cp recipes/thehive.yml /etc/rsigma/thehive.yml
