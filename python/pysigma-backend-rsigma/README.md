# pySigma backend for rsigma

A [pySigma](https://github.com/SigmaHQ/pySigma) backend that emits [rsigma](https://github.com/timescale/rsigma) IR documents, so rules authored and transformed with pySigma run on the rsigma engine.

```bash
pip install pysigma-backend-rsigma sigma-cli pysigma-pipeline-sysmon
sigma convert -t rsigma -p sysmon rules/ -o rules.json
rsigma engine eval --rules rules.json < events.ndjson
```

`sigma convert` comes from [sigma-cli](https://github.com/SigmaHQ/sigma-cli), and `-p sysmon` from the pySigma Sysmon pipeline; the backend installs neither. If you already have sigma-cli, `sigma plugin install rsigma` installs the backend from the [pySigma plugin directory](https://github.com/SigmaHQ/pySigma-plugin-directory), without extras. The `rsigma` command comes from the `cli` extra below or any other rsigma install.

For `--output-dir`, pass `--output-filename-template "{stem}.json"` so rsigma recognizes the files. Every file is a self-contained document, and the directory loads with `--rules out/`. The `text` format emits one canonical IR JSON document per rule.

Extras:

- `pip install "pysigma-backend-rsigma[engine]"` adds the `rsigma` bindings for `RSigmaMatcher` (a drop-in for pySigma's `SigmaMatcher`), the `rsigma_<lint_rule>` validators, and the `rsigma_*` pipelines.
- `pip install "pysigma-backend-rsigma[cli]"` adds the `rsigma` binary, which the `rsigma_postgres`, `rsigma_lynxdb`, and `rsigma_fibratus` targets use when the bindings are not installed.

Documentation: [pySigma backend guide](https://rsigma.io/guide/pysigma-backend/).
