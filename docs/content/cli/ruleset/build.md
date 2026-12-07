---
description: "Materialize a resolved ruleset into canonical YAML files and a deterministic lockfile."
---

# `rsigma ruleset build`

{{ added "0.28.0" }}

Materialize a resolved ruleset into a directory of canonical YAML files and a lockfile.

## Synopsis

```text
rsigma ruleset build <NAME> [--config <PATH>] [-o <DIR>] [--force] [--check]
```

## Description

`ruleset build` resolves the named ruleset, emits every kept document as canonical YAML, and writes a deterministic lockfile. The output directory contains `rules/<stem>.yml`, `correlations/<stem>.yml`, `filters/<stem>.yml`, and `ruleset.lock.json`. `<stem>` is the lowercased id when it is filesystem-safe, otherwise a content hash.

Writes are atomic and minimal. The build computes the full desired file set first, writes only files whose bytes differ, removes stale `.yml` files under the three subdirectories, and writes the lockfile last. The lockfile records the spec digest, source digests, overlay files, pipelines, and every document with its hash and applied overlays. It has no timestamps, so an unchanged rebuild is byte-identical. Source and overlay digests read CRLF line endings as LF, so a checkout that converts line endings produces the same lockfile. {{ added "0.28.0" }}

The build refuses to write into an existing non-empty directory that has no `ruleset.lock.json` unless `--force` is given. It never deletes anything outside the three subdirectories.

Every entry the build touches is physically inside the output directory. A `rules/`, `correlations/`, or `filters/` subdirectory that is a symlink fails the build with exit 3 (and counts as drift under `--check`), and a symlink where a generated file or the lockfile goes is replaced with a regular file rather than written through. {{ added "0.29.0" }} The output directory and its subdirectories are held open while the build writes, through directory descriptors on Unix and handles that block renames on Windows, so this holds even if the tree changes during the build: a subdirectory swapped for a symlink mid-build cannot redirect a write or a removal. {{ added "0.29.0" }}

Every emitted document is parsed back before anything is written. A document that does not read back as one document of the same kind with the same id, name, title, and custom attributes fails the build with exit 3, and so does the same check in `--check`, `ruleset diff`, and every command that loads a ruleset by name. Custom attributes named after a standard Sigma key or `action` are written under a `custom_attributes:` block so they read back unchanged. {{ added "0.29.0" }}

A source parse error fails the build with exit 2 and lists the errors. Resolution errors exit 3. With `--check`, the build writes nothing and exits 1 when the directory differs from what a build would write.

The output defaults to the ruleset's `output` key. Pass `-o` to override it. A ruleset `output` from a project file (`./rsigma.yaml` or `.rsigmarc`) that resolves outside the project is ignored with a warning; see [Project config trust](../../reference/configuration.md#project-config-trust). {{ added "0.29.0" }} Such an output is checked again when the build opens it, may not lie in [version-control metadata](../../reference/configuration.md#version-control-metadata) or a repository a `gitdir:` pointer names, and every directory from the project down to it is opened without following links. A non-empty output directory from a project file is written into only when rsigma recorded writing its `ruleset.lock.json` in its [artifact registry](../../reference/configuration.md#artifact-registry), and every generated file the build would replace or remove must be one rsigma recorded writing and that is unchanged since. A lockfile in the checkout is not evidence, because a checkout can plant one in any directory. Every file is checked before any is touched; otherwise the build fails with exit 3 (`holds a ruleset.lock.json that ruleset build did not write`, `refusing to replace <path>`, or `refusing to remove <path>`) and changes nothing. `--force` or the operator's `global.allow_project_overwrite: true` lifts these checks. The build records every file it writes, and a stale file it removes loses its record. {{ added "0.29.0" }}

Sources may hold [IR documents](../../guide/ir-documents.md). Their rules and correlations are written as canonical Sigma YAML like every other kept document. {{ added "unreleased" }}

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--config` | discovery | Configuration file to read rulesets from. |
| `--output` / `-o` | the ruleset's `output` | Output directory. |
| `--force` | off | Write into a non-empty directory that has no lockfile. For an output a project file names, also replace or remove files rsigma has no record of writing, such as a committed build rebuilt in a fresh CI checkout. {{ added "0.29.0" }} |
| `--check` | off | Report drift and exit 1 instead of writing. |

## Examples

### Build a ruleset

```bash
rsigma ruleset build linux_edge -o build/linux_edge
```

### Verify committed output in CI

```bash
rsigma ruleset build linux_edge -o build/linux_edge --check
```

### Load the build output

```bash
rsigma engine eval --rules build/linux_edge --event @event.json
rsigma engine daemon --rules build/linux_edge
```

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | The build wrote the output, or `--check` found no drift. |
| `1` | `--check` found drift. |
| `2` | A source had parse errors. |
| `3` | Resolution error, missing output directory, non-empty directory without `--force`, unreadable configuration, or an emitted document that does not read back as itself. |

## See also

- [`rsigma ruleset diff`](diff.md)
- [`rsigma ruleset show`](show.md)
- [Rulesets guide](../../guide/rulesets.md)
