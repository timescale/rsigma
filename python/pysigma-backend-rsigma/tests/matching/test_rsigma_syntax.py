import pytest
from helpers import make_event
from sigma.collection import SigmaCollection

from sigma.backends.rsigma.matching import RSigmaMatcher

pytestmark = pytest.mark.engine

N_OF = """title: N of
logsource: {product: windows}
detection:
    selection_a: {A: 1}
    selection_b: {B: 2}
    selection_c: {C: 3}
    condition: 2 of selection_*
"""

ARRAY = """title: Array
sigma-version: 3
logsource: {product: windows}
detection:
    selection:
        connections[any].ip|cidr: '10.0.0.0/8'
    condition: selection
"""


def test_n_of_matches():
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(N_OF))
    assert len(matcher.match(make_event({"A": 1, "B": 2}))) == 1
    assert matcher.match(make_event({"A": 1})) == []


def test_array_path_matches():
    matcher = RSigmaMatcher(SigmaCollection.from_yaml(ARRAY))
    assert len(matcher.match(make_event({"connections": [{"ip": "10.1.2.3"}]}))) == 1
    assert matcher.match(make_event({"connections": [{"ip": "192.168.1.1"}]})) == []
