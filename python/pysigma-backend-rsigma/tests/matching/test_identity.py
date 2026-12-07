import pytest
from helpers import make_event, rule
from sigma.collection import SigmaCollection

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine


def test_identity():
    collection = SigmaCollection.from_yaml(rule("EventID: 1"))
    matcher = RSigmaMatcher(collection)
    event = make_event({"EventID": 1})
    matches = matcher.match(event)
    assert len(matches) == 1
    assert matches[0].rule is collection.rules[0]
    assert matches[0].events[0] is event
