---
description: "Reference for rsigma taxii store: import a local STIX 2.1 bundle JSON file into an on-disk STIX object store for threat intelligence workflows."
sandbox: taxii
---

# `rsigma taxii store`

{{ added "0.23.0" }}

Import a local [STIX 2.1](https://oasis-open.github.io/cti-documentation/stix/intro) bundle JSON file into an on-disk store ([`FsStore`](../../library/rstix.md#rstix-graph-marking-store)).

Requires the `taxii-sync` Cargo feature (included in prebuilt release binaries and the GHCR image built with `--all-features`).

## Synopsis

```text
rsigma taxii store --bundle <FILE> --store <DIR> [OPTIONS]
```

Use `--bundle -` to read bundle JSON from stdin.

## Description

`taxii store` parses a STIX bundle from disk (or stdin) and imports it with [`FsStore::import_bundle`](../../library/rstix.md#rstix-graph-marking-store). Validation uses the same `Validator::producer_strict()` profile as [`taxii sync`](sync.md): per-object validation before import, with the References phase skipped (appropriate for large bundles where refs resolve after the full import).

Re-running against the same store is idempotent: unchanged objects increment `objects_deduplicated` rather than `objects_added`.

{{ added "0.29.0" }} The store keeps at most 1,000 versions of an object, dropping the oldest, and never replaces a stored marking definition with a different one under the same id (STIX marking definitions are not versioned). The summary counts the versions dropped in `versions_dropped` and the marking definitions refused in `marking_conflicts`, and stderr names each refused one in a `warning: kept the stored marking definition <id>` line.

Each object is stored as the bundle has it, with its custom (`x_*`) properties, top-level extension properties, and other unknown top-level properties. {{ added "0.29.0" }}

Use this for air-gapped feeds, local MITRE ATT&CK JSON releases, CI fixtures, and development without a TAXII server. For network ingest, use [`taxii sync`](sync.md).

## Flags

### Required

| Flag | Description |
|------|-------------|
| `--bundle <FILE>` | STIX bundle JSON path, or `-` for stdin. |
| `--store <DIR>` | [`FsStore`](../../library/rstix.md#rstix-graph-marking-store) root directory (created when missing). |

### Import / validation

| Flag | Default | Description |
|------|---------|-------------|
| `--bundle-id <ID>` | bundle file `id` | Synthetic bundle id for [`export_bundle`](../../library/rstix.md#rstix-graph-marking-store). |
| `--allow-custom` | off | Parse MITRE ATT&CK and other custom SDOs (`x_*` types). Required for enterprise ATT&CK bundle files. Object ids must still follow the STIX 2.1 type-name rules, so a custom id cannot name a path outside the store. {{ added "0.28.0" }} |
| `--strict` | on | Exit `1` when validation rejects one or more objects. |
| `--allow-invalid` | off | Import objects even when validation fails (diagnostics still recorded; conflicts with `--strict`). |

## Output

Structured summary via the global [`--output-format`](../index.md#global-flags) flag (`json`, `ndjson`, `table`, `csv`, `tsv`). Validation rejections are listed on stderr when progress output is enabled.

The store is opened with the `--allow-custom` setting the command writes with. A file under `objects/` that cannot be read or parsed with that setting is skipped with a `warning: skipped store file <path>: <reason>` line on stderr, and the rest of the store still loads. A custom object in a store opened without `--allow-custom` is skipped this way and stays on disk. An object whose stored form would not load back is refused before anything is written, and the command exits `3`. {{ added "0.29.0" }}

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Import completed; no validation rejections (or `--allow-invalid`). |
| `1` | Validation rejected one or more objects under default `--strict`. |
| `3` | Configuration, parse, or store error. |

## Examples

Import a local bundle into `./stix-store`:

```bash
rsigma taxii store \
  --bundle ./feeds/indicators.json \
  --store ./stix-store
```

Import MITRE ATT&CK Enterprise release JSON (custom types):

```bash {sandbox="Needs the MITRE ATT&CK bundle, which the sandbox cannot download"}
rsigma taxii store \
  --bundle ./enterprise-attack-19.2.json \
  --store ./attck-store \
  --allow-custom
```

Pipe bundle JSON from another tool:

```bash {sandbox="The sandbox has no internet access to download the bundle"}
curl -fsS https://example.com/bundle.json | rsigma taxii store --bundle - --store ./stix-store
```

Point daemon enrichment at the same directory:

```bash
rsigma engine daemon -r rules/ \
  --stix-store ./attck-store \
  --enrichers enrichers.yml \
  --input http --output stdout
```

## See also

- [`taxii sync`](sync.md): paginated TAXII collection ingest
- [Enrichers: STIX local store lookup](../../guide/enrichers.md#stix-local-stix-store-lookup)
- [Feature flags: `taxii-sync`](../../reference/feature-flags.md#rsigma-cli)
