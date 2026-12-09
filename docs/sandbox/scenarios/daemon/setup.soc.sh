mkdir -p rules/correlations
cat > rules/correlations/brute_force.yml <<'EOF'
title: Brute Force Against One Account
id: 6f1a3b5c-7d9e-4f20-8a1b-2c3d4e5f6a05
status: test
description: Three or more failed logons for the same account within five minutes.
author: RSigma docs
date: 2026-11-29
correlation:
    type: event_count
    rules:
        - failed_logon
    group-by:
        - TargetUserName
    timespan: 5m
    condition:
        gte: 3
level: high
tags:
    - attack.credential-access
    - attack.t1110
EOF
cat > backup-window.ndjson <<'EOF'
{"EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"srv-bk01","User":"CORP\\svc_backup","Image":"C:\\Windows\\System32\\vssadmin.exe","CommandLine":"vssadmin.exe delete shadows /for=D: /oldest /quiet","ParentImage":"C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe"}
{"EventID":1,"Channel":"Microsoft-Windows-Sysmon/Operational","Computer":"srv-bk02","User":"CORP\\svc_backup","Image":"C:\\Windows\\System32\\vssadmin.exe","CommandLine":"vssadmin.exe delete shadows /for=E: /oldest /quiet","ParentImage":"C:\\Program Files\\Veeam\\Backup\\VeeamAgent.exe"}
EOF

# Not the project rsigma.yaml: capture would then apply to every daemon a
# docs block starts from this directory.
cat > /var/lib/rsigma/daemon.yaml <<'EOF'
daemon:
  api:
    allow_unauthenticated: true
    allowed_hosts: [soc, rsigma.internal, daemon.internal, 10.0.0.10]
    tls:
      allow_plaintext: true
  dispositions:
    enabled: true
  capture:
    enabled: true
    spool_dir: /var/lib/rsigma/capture
  schema:
    observe: true
    discover: true
  tap:
    enabled: true
    max_sessions: 8
  tail:
    enabled: true
    max_sessions: 8
EOF
cat > daemon.yaml <<'EOF'
daemon:
  dispositions:
    enabled: true
  capture:
    enabled: true
    spool_dir: /var/lib/rsigma/capture
EOF
setsid rsigma engine daemon --config /var/lib/rsigma/daemon.yaml -r rules/ \
  --input http --api-addr 0.0.0.0:9090 \
  --alert-pipeline alert-pipeline.yml --source sources.yml --observe-fields \
  --state-db /var/lib/rsigma/state.db \
  --output file:///var/log/rsigma/detections.ndjson \
  < /dev/null > /var/log/rsigma/daemon.log 2>&1 &

i=0
until curl -fs http://127.0.0.1:9090/readyz > /dev/null; do
  i=$((i + 1))
  [ "$i" -lt 100 ] || { cat /var/log/rsigma/daemon.log >&2; exit 1; }
  sleep 0.2
done
curl -fs -X POST http://127.0.0.1:9090/api/v1/events --data-binary @events.ndjson > /dev/null
curl -fs -X POST http://127.0.0.1:9090/api/v1/events --data-binary @backup-window.ndjson > /dev/null
sleep 2
curl -fs http://127.0.0.1:9090/api/v1/incidents | jq -c '.incidents[] | {
    scope: "incident",
    incident_id,
    verdict: (if (.group_by["event.Computer"] // "" | startswith("srv-bk")) then "false_positive" else "true_positive" end),
    analyst: "alice"
  }' > /tmp/verdicts.ndjson
curl -fs -X POST http://127.0.0.1:9090/api/v1/dispositions --data-binary @/tmp/verdicts.ndjson > /dev/null
rm -f /tmp/verdicts.ndjson

mkdir -p /run/secrets
echo sandbox-token > /run/secrets/rsigma-token
