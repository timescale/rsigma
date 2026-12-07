---
description: "Use the pySigma backend for rsigma: emit IR documents from sigma-cli, forward pipeline state, and load them in rsigma."
---

# pySigma Backend

{{ added "unreleased" }}

`pySigma-backend-rsigma` is a pySigma backend that emits rsigma IR documents, so pySigma stays the authoring frontend and rsigma becomes the execution target.

```bash
pip install pySigma-backend-rsigma
sigma convert -t rsigma rules/ -o rules.json
rsigma engine eval --rules rules.json < events.ndjson
```

With `--output-dir`, pass `--output-filename-template "{stem}.json"` so rsigma recognizes the files. The resulting directory loads with `--rules out/`.

The backend carries every pySigma feature that can be represented in the IR: modifiers, pipelines (including state, query expressions, postprocessing, and finalizers), filters, correlations, `rsigma.*` attributes, `N of` selectors, and array paths. Pipeline state is written as `rsigma.pipeline_state`, which rsigma's native backends honor. See [IR Documents](ir-documents.md) for the format and loading rules.
