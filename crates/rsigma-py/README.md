# rsigma

Python bindings for [rsigma](https://github.com/timescale/rsigma), a Sigma rule toolchain.

Build from source with `maturin develop`, or install a wheel with `pip install rsigma`.

```python
import rsigma

result = rsigma.parse("title: T\nlogsource:\n    product: windows\ndetection:\n    selection:\n        EventID: 1\n    condition: selection\n")
print(result.collection["rules"][0]["title"])
```
