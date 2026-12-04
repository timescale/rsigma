---
description: "Run RSigma with Docker: the signed multi-arch ghcr.io/timescale/rsigma image, its SBOM and SLSA provenance, verification, and hardened run flags."
---

# Docker

`rsigma` ships as a multi-arch container image at `ghcr.io/timescale/rsigma`. Images are built from the Alpine-based builder in the repo-root [Dockerfile](https://github.com/timescale/rsigma/blob/main/Dockerfile), scanned by Grype (a critical CVE stops the release before the image is tagged or signed), signed with keyless cosign, and shipped with an SPDX SBOM plus a signed SLSA build provenance attestation. The runtime image runs `FROM scratch` with no shell and no package manager.

## Image

| Property | Value |
|----------|-------|
| Registry | `ghcr.io/timescale/rsigma` |
| Tags | `{{ rsigma.version }}` and the minor line (for example `0.20`) on every release, and `latest` for the newest release |
| Architectures | `linux/amd64`, `linux/arm64` |
| Base image | `FROM scratch` (no shell, no package manager) |
| User | `65534:65534` (`nobody:nogroup`) |
| Entrypoint | `/rsigma` |
| Features | built with `--all-features` (see [Feature Flags](../reference/feature-flags.md)), so `rsigma --features` lists every one: `daemon`, `ocsf`, `mcp`, `daemon-nats`, `daemon-otlp`, `daemon-tls`, `logfmt`, `cef`, `evtx`, `daachorse-index`, `hunt-postgres`, `taxii-sync`, `stix-draft`, `stix-enrich`, `stix-source`, `mmdb-enrich`, `mmdb-mmap`, and `dns-enrich` |

## Pull and run

```bash
docker pull ghcr.io/timescale/rsigma:latest
docker run --rm ghcr.io/timescale/rsigma:latest --help
```

Any `rsigma` subcommand works as the container argument:

```bash
docker run --rm -v "$PWD/rules:/rules:ro" \
    ghcr.io/timescale/rsigma:latest \
    rule validate /rules/
```

## Pin to a release tag

Production deployments should pin to a specific version, not `latest`:

```bash
docker run --rm ghcr.io/timescale/rsigma:{{ rsigma.version }} --version
```

For full immutability, pin by image digest. Run `inspect` to find the digest, then reference it directly:

```bash
docker buildx imagetools inspect ghcr.io/timescale/rsigma:{{ rsigma.version }}
# Note the Digest line, then:
docker run --rm ghcr.io/timescale/rsigma@sha256:<digest> --version
```

## Verify the signature

The release workflow signs each image keylessly with Sigstore: GitHub Actions issues an OIDC token for the run, Fulcio turns it into a short-lived certificate naming the workflow file and the git ref, and the signature is recorded in the Rekor transparency log. Verify a pinned release with [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) against that exact identity:

```bash
cosign verify \
    --certificate-identity 'https://github.com/timescale/rsigma/.github/workflows/docker.yml@refs/tags/v{{ rsigma.version }}' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    ghcr.io/timescale/rsigma:{{ rsigma.version }}
```

For `latest`, or any release without naming its version, match the identity with an anchored pattern instead:

```bash
cosign verify \
    --certificate-identity-regexp '^https://github\.com/timescale/rsigma/\.github/workflows/docker\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    ghcr.io/timescale/rsigma:latest
```

A pass proves that the image's manifest digest was signed by the `docker.yml` workflow of the `timescale/rsigma` repository, running for that release tag (any `vX.Y.Z` tag with the pattern), and that nothing changed after signing. The signed manifest is the multi-arch index, which lists each platform's image and its SBOM and BuildKit provenance by digest, so the signature covers those too. Signatures from another repository (including one whose name only starts with `rsigma`), another workflow, or a branch or other ref do not match. The `0.14.0` image is the one exception among published releases: it was rebuilt from `main` after its release run failed, so its signer is `https://github.com/timescale/rsigma/.github/workflows/docker.yml@refs/heads/main`. Run this as part of your container admission flow or before promoting an image into production, and deploy by the digest you verified (see [Pin to a release tag](#pin-to-a-release-tag)) so the tag cannot move between verification and pull.

The same workflow attaches a signed SLSA build provenance attestation (SLSA v1.0 Build Level 2) that records the source commit, the workflow, and the run. Verify it with the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify oci://ghcr.io/timescale/rsigma:{{ rsigma.version }} \
    --repo timescale/rsigma \
    --cert-identity 'https://github.com/timescale/rsigma/.github/workflows/docker.yml@refs/tags/v{{ rsigma.version }}' \
    --deny-self-hosted-runners
```

This proves the same signer as the cosign check and that the build ran on a GitHub-hosted runner. The release workflow runs both checks right after signing and fails if either does not pass.

To read the SPDX SBOM for one platform:

{% raw %}
```bash
docker buildx imagetools inspect ghcr.io/timescale/rsigma:latest \
    --format '{{ json (index .SBOM "linux/amd64").SPDX }}'
```
{% endraw %}

## Hardened runtime flags

The image runs as non-root from a `FROM scratch` base; layer your container runtime on top with the standard Linux hardening flags:

```bash
docker run --rm \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --tmpfs /tmp:rw,size=64m,mode=1777 \
    -e RSIGMA_API_TOKEN \
    -v "$PWD/rules:/rules:ro" \
    -v "$PWD/pipelines:/pipelines:ro" \
    -p 9090:9090 \
    ghcr.io/timescale/rsigma:latest \
    engine daemon -r /rules/ -p /pipelines/ecs.yml --input http \
    --api-addr 0.0.0.0:9090 --allow-plaintext \
    --api-token-env RSIGMA_API_TOKEN
```

Inside a container the API has to bind a non-loopback address to be reachable through the published port, and the daemon refuses a plaintext non-loopback bind unless you pass `--tls-cert`/`--tls-key` or `--allow-plaintext`. The examples on this page use `--allow-plaintext` and publish the port on the host's loopback or behind a TLS-terminating proxy; see [TLS termination](../reference/security.md#tls-termination-for-the-api-listener) to serve TLS from the daemon itself.

{{ added "0.25.0" }}

A non-loopback bind also needs authentication, so the examples pass `--api-token-env RSIGMA_API_TOKEN` and forward the secret from the host with `-e RSIGMA_API_TOKEN` (generate one with `openssl rand -hex 32`). Clients send it as `Authorization: Bearer <token>`; `GET /healthz` and `GET /readyz` stay open for probes. Use the `daemon.api.auth` config block for per-client roles, `--tls-client-ca` for certificate-based authentication, or `--allow-unauthenticated` only when an authenticating proxy fronts the container. See [Daemon API authentication](../reference/security.md#daemon-api-authentication).

### Trusting a private CA for outbound TLS

{{ added "unreleased" }}

The image contains the Alpine system CA bundle at `/etc/ssl/certs/ca-certificates.crt`, and every outbound TLS client (webhooks, HTTP enrichers and sources, OTLP export, TAXII, the daemon client) trusts the operating system's store. To trust a private CA as well, mount a bundle that contains the system roots plus the private CA and point `SSL_CERT_FILE` at it. `SSL_CERT_FILE` replaces the file rustls-native-certs reads, so combine the two:

```bash
cat /path/to/private-ca.pem >> ca-bundle.crt   # start from a copy of ca-certificates.crt
docker run --rm \
    -v "$PWD/ca-bundle.crt:/etc/rsigma/ca-bundle.crt:ro" \
    -e SSL_CERT_FILE=/etc/rsigma/ca-bundle.crt \
    ghcr.io/timescale/rsigma:latest engine daemon ...
```

For a single destination, a webhook `tls.ca` or `--daemon-ca` adds its CA without changing the process store. See [Trusted root certificates](../reference/security.md#trusted-root-certificates).

With a token and no `anonymous_permissions`, the API accepts any `Host` header. {{ added "0.29.0" }} An unauthenticated container accepts only `localhost`, `127.0.0.1`, and `::1`, so add `--api-allowed-host` for each name clients use (for example `--api-allowed-host rsigma` on a Compose network); requests addressed to other names get `403`. `/healthz` and `/readyz` answer any host. See [Host and Origin validation](../cli/engine/daemon.md#host-and-origin-validation). {{ added "0.29.0" }}

| Flag | Why |
|------|-----|
| `--read-only` | Root filesystem is immutable. Combined with `--tmpfs /tmp` for any scratch writes. |
| `--cap-drop=ALL` | Remove every Linux capability. rsigma never needs to bind below port 1024, modify network stacks, or trace processes. |
| `--security-opt=no-new-privileges:true` | Refuse setuid binaries gaining new capabilities. Defense in depth on top of the cap-drop. |
| `--tmpfs /tmp:...` | Read/write scratch space (only needed if you bind-mount `--state-db` writes to `/tmp`). |
| `-v ...:ro` | Mount rules and pipelines read-only. The daemon's file watcher still picks up changes. |

For correlation state persistence with `--state-db`, mount a writable directory and pick an input source that keeps the daemon alive (the default `stdin` source exits when the TTY closes, so use `--input http` or `--input nats://...` for a long-running container):

```bash
docker run --rm \
    --read-only \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    -e RSIGMA_API_TOKEN \
    -v "$PWD/rules:/rules:ro" \
    -v "$PWD/state:/state:rw" \
    -p 9090:9090 \
    ghcr.io/timescale/rsigma:latest \
    engine daemon -r /rules/ \
    --input http \
    --state-db /state/correlation.db \
    --api-addr 0.0.0.0:9090 --allow-plaintext \
    --api-token-env RSIGMA_API_TOKEN
```

On Linux hosts, the bind-mounted `$PWD/state` directory must be writable by uid `65534` (`nobody`). Either `chown -R 65534:65534 ./state` before starting, or use a Docker-managed volume (`-v rsigma-state:/state`) which Docker creates with the correct ownership.

## docker compose

A self-contained compose file for the streaming daemon with file-based persistence:

```yaml
services:
  rsigma:
    image: ghcr.io/timescale/rsigma:{{ rsigma.version }}
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    user: "65534:65534"
    command:
      - engine
      - daemon
      - --rules
      - /rules/
      - --pipeline
      - /pipelines/ecs.yml
      - --input
      - http
      - --state-db
      - /state/correlation.db
      - --api-addr
      - 0.0.0.0:9090
      - --allow-plaintext
      - --api-token-env
      - RSIGMA_API_TOKEN
    environment:
      RSIGMA_API_TOKEN: ${RSIGMA_API_TOKEN:?set RSIGMA_API_TOKEN to the API bearer token}
    ports:
      - "127.0.0.1:9090:9090"
    volumes:
      - ./rules:/rules:ro
      - ./pipelines:/pipelines:ro
      - rsigma-state:/state:rw
    tmpfs:
      - /tmp:rw,size=64m,mode=1777
    healthcheck:
      # /rsigma is the entrypoint; use the binary as the health command.
      # The container has no shell, so this exec form is required.
      test: ["CMD", "/rsigma", "--version"]
      interval: 30s
      timeout: 5s
      retries: 3
    restart: unless-stopped

volumes:
  rsigma-state:
```

The healthcheck above only verifies the binary runs. For a real readiness probe, scrape `GET /readyz` from outside the container (Prometheus, an orchestrator's probe, or a sidecar). The `FROM scratch` image has no `curl` or `wget` for in-container HTTP checks.

## OTLP and NATS

Both feature paths require nothing extra at the image level (the published image is built `--all-features`). For NATS, point `--input nats://...` at the broker and pass credentials via `--nats-creds` or `NATS_CREDS`:

```bash
docker run --rm \
    -e NATS_CREDS=/etc/rsigma/nats.creds \
    -e RSIGMA_API_TOKEN \
    -v "$PWD/rules:/rules:ro" \
    -v "$PWD/nats.creds:/etc/rsigma/nats.creds:ro" \
    ghcr.io/timescale/rsigma:{{ rsigma.version }} \
    engine daemon -r /rules/ \
    --input "nats://nats.internal:4222/events.>" \
    --api-addr 0.0.0.0:9090 --allow-plaintext \
    --api-token-env RSIGMA_API_TOKEN
```

For OTLP, expose port 9090 (HTTP/REST + OTLP/HTTP + gRPC all share one listener) and point upstream agents at `http://<host>:9090/v1/logs`. See [OTLP Integration](../guide/otlp-integration.md) for agent-side recipes.

## GeoIP databases

The image includes the `mmdb-enrich` feature, so `type: mmdb` enrichers work without a custom build. Databases are not bundled; mount the directory that holds them read-only and reference the file with `db_path`:

```bash
docker run --rm \
    -e RSIGMA_API_TOKEN \
    -v "$PWD/rules:/rules:ro" \
    -v "$PWD/enrichers:/enrichers:ro" \
    -v /var/lib/geoip:/var/lib/geoip:ro \
    -p 9090:9090 \
    ghcr.io/timescale/rsigma:latest \
    engine daemon -r /rules/ --enrichers /enrichers/enrichers.yml \
    --input http \
    --api-addr 0.0.0.0:9090 --allow-plaintext \
    --api-token-env RSIGMA_API_TOKEN
```

Mount the containing directory rather than a single file. A bind mount of one file pins that inode, so when `geoipupdate` replaces the database by writing a new file and renaming it over the old path, the container keeps seeing the old inode and the enricher never observes the change. Mounting the directory means the renamed file appears at the same path inside the container, and the enricher reloads it on its next check (about once a minute). See [Enrichers: `mmdb`](../guide/enrichers.md#mmdb-local-mmdb-lookup) for the enricher schema and reload behavior.

The container runs as uid `65534`, so the database files must be readable by that user; a mode of `0644` on the host works. The enricher only reads the file, so `:ro` is correct.

The image also includes `mmdb-mmap`, so an entry can set `mmap: true` to map the database instead of reading it into each container's memory. Containers on one host that map the same file share its page cache. A mapped file must still be replaced by renaming a new file over it; writing to it in place on the host can crash the daemon with `SIGBUS`. {{ added "0.28.0" }}

## DNS lookups

{{ added "0.28.0" }} The image includes the `dns-enrich` feature, so `type: dns` enrichers work without a custom build. With no `nameservers` configured, the enricher resolves through the `/etc/resolv.conf` that Docker provides for the container, which points at the host's resolver unless you override it. Nothing needs to be mounted.

To send queries to a specific resolver, list it under `nameservers` in the enricher block, for example `["10.0.0.53"]` or `["[2001:db8::53]:5353"]`. See [Enrichers: `dns`](../guide/enrichers.md#dns-dns-lookup) for the schema and cache behavior.

## Building from source

For non-standard feature combinations or local development, build the image with `docker buildx`:

```bash
git clone https://github.com/timescale/rsigma.git
cd rsigma
docker buildx build -t rsigma:local --load .
docker run --rm rsigma:local --version
```

The Dockerfile uses two cargo build layers: one that compiles only the dependency graph (so `Cargo.toml` edits don't invalidate the full build) and one that compiles the workspace itself. Cold builds take ~5 minutes on a current laptop; subsequent builds with unchanged dependencies finish in well under a minute.

## What's not in the image

The image ships only the runtime `rsigma` binary. It does not include:

- `rsigma-lsp` (the LSP server). Install separately for editor integration; see [Editors](../editors/vscode.md).
- The repo's `.cargo`, `target`, or any source files.
- A shell, busybox, or any package manager. Operations that require entering the container (debugging, ad-hoc inspection) need a sidecar or a different image base.

If you need a shell-equipped variant, build locally with the alternative Alpine base referenced in the Dockerfile comments:

```dockerfile
# Swap the runtime stage:
FROM docker/library/alpine:3.21
```

## See also

- [Kubernetes](kubernetes.md) for running the image in a cluster with probes, a state volume, and a restricted security context.
- [systemd](systemd.md) for running the binary as a hardened host service.
- [Serverless](serverless.md) for one batch run per invocation in AWS Lambda or a scheduled container job.
- [Streaming Detection](../guide/streaming-detection.md) for daemon configuration that the container runs.
- [Observability](../guide/observability.md) for the metrics endpoint exposed by the running container.
- [Security Hardening](../reference/security.md) for the supply-chain controls (cosign, SLSA, SBOM, Grype scan gate).
- [Feature Flags](../reference/feature-flags.md) for what `--all-features` includes.
- The [Dockerfile](https://github.com/timescale/rsigma/blob/main/Dockerfile) for the build pipeline.
