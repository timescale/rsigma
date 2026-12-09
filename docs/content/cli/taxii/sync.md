---
description: "Reference for rsigma taxii sync: fetch objects from a TAXII 2.1 collection and persist them in a local on-disk STIX 2.1 store."
---

# `rsigma taxii sync`

{{ added "0.23.0" }}

Fetch objects from a [TAXII 2.1](https://oasis-open.github.io/cti-documentation/taxii/intro) collection and persist them in a local on-disk STIX store ([`FsStore`](../../library/rstix.md#rstix-graph-marking-store)).

Requires the `taxii-sync` Cargo feature (included in prebuilt release binaries and the GHCR image built with `--all-features`).

## Synopsis

```text
rsigma taxii sync --server <URL> --collection <ID> --store <DIR> [OPTIONS]
```

## Description

`taxii sync` calls [`ingest_collection_with_bundle_id`](../../library/rstix.md#rstix-taxii-client) with `IngestOptions::producer_strict()`: per-object validation before import, with the References phase skipped for paginated pages (see [validate-on-ingest](../../library/rstix.md#rstix-taxii-client)). The TAXII client fetches one page at a time (`--limit`, default 64); forward references across pages resolve after the full collection is imported.

When `--api-root` is omitted, the client runs TAXII discovery and uses the server-declared default API root. Pass `--api-root` explicitly when the feed uses a non-default root.

Re-running sync against the same store is idempotent: unchanged objects increment `objects_deduplicated` rather than `objects_added`.

{{ added "0.29.0" }} A sync fetches at most `--max-pages` pages and receives at most `--max-objects` objects. When the collection has more, the sync fails with exit code `3` once it reaches either limit (before importing the page that would pass `--max-objects`), and the pages imported before stay in the store. A page holding more than twice `--limit` objects fails the sync before its objects are parsed.

{{ added "0.29.0" }} The store keeps at most 1,000 versions of an object, dropping the oldest, and never replaces a stored marking definition with a different one under the same id (STIX marking definitions are not versioned). The summary counts the versions dropped in `versions_dropped` and the marking definitions refused in `marking_conflicts`, and stderr names each refused one in a `warning: kept the stored marking definition <id>` line.

### Network egress

{{ added "0.29.0" }} Every request follows the `default` [egress policy](../../reference/security.md#http-egress-policy-ssrf-defense): a server, API root, absolute URL, or redirect that leads to a link-local or cloud-metadata address fails with `destination address rejected` before anything connects to it. Loopback and private addresses stay reachable, so an internal TAXII server works.

The command goes through the proxy `HTTPS_PROXY`, `HTTP_PROXY`, or `ALL_PROXY` names, and `NO_PROXY` hosts go direct. Behind a proxy, each destination is checked before the request reaches the proxy: an IP literal or a cloud-metadata host name (such as `metadata.google.internal`) the policy denies is refused, and so is a host that resolves locally to a denied address. Redirects are followed one hop at a time with the same check per hop, at most 10 hops, never from HTTPS to HTTP, and credentials are sent only to the original scheme, host, and port.

## Flags

### Required

| Flag | Description |
|------|-------------|
| `--server <URL>` | TAXII server base URL (scheme + host, optional path prefix). |
| `--collection <ID>` | Collection id to ingest. |
| `--store <DIR>` | [`FsStore`](../../library/rstix.md#rstix-graph-marking-store) root directory (created when missing). |

### Connection

| Flag | Default | Description |
|------|---------|-------------|
| `--api-root <URL>` | discovery | Full API root URL. When omitted, discovery runs and the `default` API root is used. |
| `--timeout <DURATION>` | `60s` | HTTP timeout (`humantime` duration). |
| `--limit <N>` | `64` | TAXII page size (`limit` query parameter). Must be &gt; 0. A page with more than twice this many objects fails the sync. {{ added "0.29.0" }} |
| `--max-pages <N>` | `10000` | Most objects pages one sync fetches. Must be &gt; 0. {{ added "0.29.0" }} |
| `--max-objects <N>` | `1000000` | Most objects one sync receives. Must be &gt; 0. {{ added "0.29.0" }} |
| `--allow-insecure-http` | off | Allow `http://` URLs (local tests and wiremock only). |
| `--allow-custom` | off | Parse MITRE ATT&CK and other custom SDOs (`x_*` types). Object ids must still follow the STIX 2.1 type-name rules, so a custom id cannot name a path outside the store. {{ added "0.28.0" }} |

### Authentication (at most one)

| Flag | Env | Description |
|------|-----|-------------|
| `--bearer-token <TOKEN>` | `RSIGMA_TAXII_BEARER_TOKEN` | `Authorization: Bearer …`. Export the env var or pass `--bearer-token` on the **same** command line; a bare assignment on the previous line is not inherited by the next command in most shells. |
| `--basic-user` + `--basic-password` | `RSIGMA_TAXII_BASIC_PASSWORD` | HTTP Basic |
| `--api-key <VALUE>` | `RSIGMA_TAXII_API_KEY` | Custom header (name via `--api-key-header`, default `X-API-Key`) |

### mTLS

| Flag | Description |
|------|-------------|
| `--client-cert-pem` + `--client-key-pem` | PEM certificate and private key |
| `--client-p12` + `--client-p12-password` | PKCS#12/PFX identity (`RSIGMA_TAXII_CLIENT_P12_PASSWORD`) |

### Import / validation

| Flag | Default | Description |
|------|---------|-------------|
| `--bundle-id <ID>` | `bundle--00000000-0000-0000-0000-000000000001` | Synthetic bundle id for [`export_bundle`](../../library/rstix.md#rstix-graph-marking-store). |
| `--strict` | on | Exit `1` when validation rejects one or more objects. |
| `--allow-invalid` | off | Import objects even when validation fails (diagnostics still recorded; conflicts with `--strict`). |

## Output

Structured summary via the global [`--output-format`](../index.md#global-flags) flag (`json`, `ndjson`, `table`, `csv`, `tsv`). Validation rejections are listed on stderr when progress output is enabled.

Each object is stored as the server sent it, with its custom (`x_*`) properties, top-level extension properties, and other unknown top-level properties. {{ added "0.29.0" }}

The store is opened with the `--allow-custom` setting the command writes with. A file under `objects/` that cannot be read or parsed with that setting is skipped with a `warning: skipped store file <path>: <reason>` line on stderr, and the rest of the store still loads. A custom object in a store opened without `--allow-custom` is skipped this way and stays on disk. An object whose stored form would not load back is refused before anything is written, and the command exits `3`. {{ added "0.29.0" }}

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Sync completed; no validation rejections (or `--allow-invalid`). |
| `1` | Validation rejected one or more objects under default `--strict`. |
| `3` | Configuration, store, or TAXII client error, including a sync that reached `--max-pages` or `--max-objects` or a page larger than twice `--limit`. |

## Examples

Sync a collection into `./stix-store` with a bearer token:

```bash
rsigma taxii sync \
  --server https://taxii.example.com/ \
  --api-root https://taxii.example.com/api1/ \
  --collection <COLLECTION_ID> \
  --store ./stix-store \
  --bearer-token "$RSIGMA_TAXII_BEARER_TOKEN" \
  --allow-custom
```

Feed daemon enrichment: point `engine daemon --stix-store` at the same directory and declare a `type: stix` enricher. See [Enrichers](../../guide/enrichers.md#stix-local-stix-store-lookup).

MITRE ATT&CK Enterprise (STIX 2.1 TAXII collection; requires `--allow-custom` for `x-mitre-*` types):

```bash
rsigma taxii sync \
  --server https://attack-taxii.mitre.org/ \
  --api-root https://attack-taxii.mitre.org/api/v21/ \
  --collection x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019 \
  --store ./attck-store \
  --allow-custom
```

List available collections (Enterprise, ICS, Mobile share the same ids across API roots):

```bash {sandbox="The sandbox has no internet access to reach a TAXII server"}
curl -sS \
  -H 'Accept: application/taxii+json;version=2.1' \
  'https://attack-taxii.mitre.org/api/v21/collections/' \
  | jq '.collections[] | {id, title}'
```

Pin a specific ATT&CK release by changing the API root (collection ids stay the same):

```bash
--api-root https://attack-taxii.mitre.org/api/v21/attack-19.2/
```

## See also

- [`taxii store`](store.md): import a local STIX bundle JSON file (air-gap, ATT&CK releases, fixtures)
- [rstix TAXII client](../../library/rstix.md#rstix-taxii-client)
- [Feature flags: `taxii-sync`](../../reference/feature-flags.md#rsigma-cli)
