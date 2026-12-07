# rsigma

Python bindings for [rsigma](https://github.com/timescale/rsigma), a Sigma rule toolchain: parse, lint, fix, format, and lower Sigma rules, evaluate and correlate events, convert rules with rsigma's native backends, and run the rsigma detection daemon inside a Python process.

```bash
pip install rsigma
```

Wheels cover Linux (glibc and musl) on x86_64 and aarch64, macOS on x86_64 and arm64, and Windows on x86_64, for CPython 3.11 and newer. To build from a checkout, run `uv sync --no-install-project` and then `uv run --no-sync maturin develop --uv` in `crates/rsigma-py`. The package builds with its `release-python` profile; `--release` would override it.

```python
import rsigma

engine = rsigma.Engine()
engine.add_yaml("title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n")
print(engine.evaluate({"EventID": 1})[0]["rule_title"])
```

Evaluation releases the GIL, results have the same fields as the rsigma CLI's NDJSON output, and `rsigma.Daemon` delivers daemon results to a Python callback in batches. The `rsigma` binary itself is on PyPI as `rsigma-cli`, and the pySigma backend as `pysigma-backend-rsigma`.

Documentation: [Python library](https://rsigma.io/library/python/).
