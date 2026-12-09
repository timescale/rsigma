# Runs once in a freshly booted machine. The guest programs and the docs
# scenarios are read-only host mounts at /opt/sandbox and /mnt/scenarios.
set -e
for f in /opt/sandbox/bin/*; do
  cp "$f" "/usr/bin/${f##*/}"
  chmod 755 "/usr/bin/${f##*/}"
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
