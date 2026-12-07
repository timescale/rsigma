# pySigma backend for rsigma

A pySigma backend that emits rsigma IR documents.

```bash
pip install pysigma-backend-rsigma
sigma convert -t rsigma -p sysmon rules/ -o rules.json
rsigma engine eval --rules rules.json < events.ndjson
```

For `--output-dir`, pass `--output-filename-template "{stem}.json"` so rsigma
recognizes the files. The resulting directory loads with `--rules out/`.

The `text` format emits one canonical IR JSON document per rule.
