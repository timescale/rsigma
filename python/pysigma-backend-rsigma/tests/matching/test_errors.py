import importlib
import sys

import pytest
from helpers import make_event
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaRegularExpressionError
from sigma.policy import SigmaPolicy
from sigma.policy.regex_engine import PythonRegexEngine

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine


def test_missing_extra(monkeypatch):
    from sigma.backends.rsigma import matching

    monkeypatch.setitem(sys.modules, "rsigma", None)
    with pytest.raises(ImportError, match="pysigma-backend-rsigma\\[engine\\]"):
        importlib.reload(matching)
    monkeypatch.undo()
    importlib.reload(matching)


def test_lookaround_regex_raises():
    policy = SigmaPolicy(regex_engine=PythonRegexEngine())
    collection = SigmaCollection.from_yaml(
        """title: Bad
logsource: {product: windows}
detection:
    selection:
        Value|re: '(?=a)b'
    condition: selection
""",
        policy=policy,
    )
    with pytest.raises(SigmaRegularExpressionError, match="rule 'Bad'"):
        RSigmaMatcher(collection)


def test_lookaround_regex_collected_while_other_rules_match():
    policy = SigmaPolicy(regex_engine=PythonRegexEngine())
    collection = SigmaCollection.from_yaml(
        """title: Good
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Bad
logsource: {product: windows}
detection:
    selection:
        Value|re: '(?=a)b'
    condition: selection
""",
        policy=policy,
    )
    matcher = RSigmaMatcher(collection, collect_errors=True)
    assert [(error.rule.title, error.phase) for error in matcher.errors] == [("Bad", "compile")]
    assert len(matcher.match(make_event({"a": "b"}))) == 1


def test_per_rule_fallback_loads_each_rule_once():
    policy = SigmaPolicy(regex_engine=PythonRegexEngine())
    collection = SigmaCollection.from_yaml(
        """title: Good
name: good
logsource: {product: windows}
detection:
    selection: {a: b}
    condition: selection
---
title: Count
name: count
correlation:
    type: event_count
    rules: [good]
    group-by: [a]
    timespan: 5m
    condition: {gte: 2}
---
title: Chained
correlation:
    type: event_count
    rules: [count]
    group-by: [a]
    timespan: 5m
    condition: {gte: 1}
---
title: Bad
logsource: {product: windows}
detection:
    selection:
        Value|re: '(?=a)b'
    condition: selection
""",
        policy=policy,
    )
    matcher = RSigmaMatcher(collection, collect_errors=True)
    assert [(error.rule.title, error.phase) for error in matcher.errors] == [("Bad", "compile")]
    assert sorted(matcher.rule_matchers) == ["Good"]
    matches = matcher.bulk_match([make_event({"a": "b"}), make_event({"a": "b"})])
    assert [match.rule.title for match in matches] == ["Good", "Good", "Count", "Chained"]
