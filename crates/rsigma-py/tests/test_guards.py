import math

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from rsigma._rsigma import _to_json

MAX_DEPTH = 64
MAX_NODES = 1_000_000


def nested(depth, container=list):
    value = "leaf"
    for _ in range(depth):
        value = [value] if container is list else {"k": value}
    return value


def expected_error(value, depth=0, budget=None):
    """The error the binding should raise for value, as (type, message part), or None."""
    budget = budget if budget is not None else [0]
    if depth > MAX_DEPTH:
        return ValueError, "deeper than"
    budget[0] += 1
    if budget[0] > MAX_NODES:
        return ValueError, "nodes"
    if value is None or isinstance(value, (bool, str)):
        return None
    if isinstance(value, int):
        return None if -(2**63) <= value < 2**64 else (ValueError, "outside the i64")
    if isinstance(value, float):
        return None if math.isfinite(value) else (ValueError, "finite")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                return ValueError, "keys must be strings"
            error = expected_error(item, depth + 1, budget)
            if error:
                return error
        return None
    if isinstance(value, (list, tuple)):
        for item in value:
            error = expected_error(item, depth + 1, budget)
            if error:
                return error
        return None
    return TypeError, "unsupported"


def as_json(value):
    if isinstance(value, dict):
        return {key: as_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [as_json(item) for item in value]
    return value


def test_depth_limit():
    for container in (list, dict):
        assert _to_json(nested(MAX_DEPTH, container)) == nested(MAX_DEPTH, container)
        with pytest.raises(ValueError, match="deeper than 64"):
            _to_json(nested(MAX_DEPTH + 1, container))


def test_node_cap():
    at_cap = [0] * (MAX_NODES - 1)
    assert len(_to_json(at_cap)) == MAX_NODES - 1
    with pytest.raises(ValueError, match="more than 1000000 nodes"):
        _to_json([0] * MAX_NODES)


def test_non_string_keys():
    for key in (1, None, ("a",)):
        with pytest.raises(ValueError, match="keys must be strings"):
            _to_json({key: "x"})


def test_nan_and_inf():
    for value in [float("nan"), float("inf"), float("-inf")]:
        with pytest.raises(ValueError, match="finite"):
            _to_json({"x": value})


def test_out_of_range_integers():
    assert _to_json([-(2**63), 2**64 - 1]) == [-(2**63), 2**64 - 1]
    for value in [-(2**63) - 1, 2**64]:
        with pytest.raises(ValueError, match="outside the i64"):
            _to_json({"x": value})


def test_unsupported_types():
    for value in (object(), {1, 2}, b"bytes"):
        with pytest.raises(TypeError, match="unsupported"):
            _to_json({"x": value})


leaves = (
    st.none()
    | st.booleans()
    | st.integers(min_value=-(2**65), max_value=2**65)
    | st.floats()
    | st.text(max_size=5)
    | st.frozensets(st.integers(), max_size=1)
)
trees = st.recursive(
    leaves,
    lambda children: (
        st.lists(children, max_size=3)
        | st.tuples(children, children)
        | st.dictionaries(st.text(max_size=3) | st.integers(), children, max_size=3)
    ),
    max_leaves=20,
)


@st.composite
def wrapped(draw):
    value = draw(trees)
    for _ in range(draw(st.integers(min_value=0, max_value=MAX_DEPTH + 4))):
        value = [value] if draw(st.booleans()) else {"k": value}
    return value


@given(wrapped())
@settings(max_examples=300, deadline=None)
def test_arbitrary_values_match_the_documented_limits(value):
    error = expected_error(value)
    if error is None:
        assert _to_json(value) == as_json(value)
    else:
        kind, message = error
        with pytest.raises(kind, match=message):
            _to_json(value)
