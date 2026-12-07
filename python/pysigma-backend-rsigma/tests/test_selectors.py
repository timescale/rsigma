import pytest
from sigma.exceptions import SigmaConditionError

from sigma.backends.rsigma._condition import Selector
from sigma.backends.rsigma._selectors import (
    detection_name_matches,
    name_is_visible,
    resolve_selector,
)


def test_star_only_matches_anything():
    assert detection_name_matches("*", "anything")
    assert detection_name_matches("*", "")


def test_star_suffix_matches_prefix():
    assert detection_name_matches("selection_*", "selection_main")
    assert detection_name_matches("selection_*", "selection_")
    assert not detection_name_matches("selection_*", "filter_main")


def test_star_prefix_matches_suffix():
    assert detection_name_matches("*_main", "selection_main")
    assert not detection_name_matches("*_main", "selection_alt")


def test_star_middle_matches_prefix_and_suffix():
    assert detection_name_matches("sel*main", "selection_main")
    assert not detection_name_matches("sel*main", "filter_main")
    assert not detection_name_matches("sel*main", "selection_alt")


def test_star_middle_prefix_and_suffix_do_not_overlap():
    assert not detection_name_matches("sel*lection", "selection")
    assert detection_name_matches("sel*lection", "sellection")
    assert not detection_name_matches("a_*_main", "a_main")
    assert detection_name_matches("a_*_main", "a__main")


def test_exact_match_without_star():
    assert detection_name_matches("selection", "selection")
    assert not detection_name_matches("selection", "filter")
    assert not detection_name_matches("selection", "selection_main")


def test_underscore_pattern_is_literal():
    assert detection_name_matches("_helper", "_helper")
    assert not detection_name_matches("_helper", "helper")
    assert detection_name_matches("*", "_helper")


def test_them_skips_underscore_names():
    assert resolve_selector(Selector("any", None), ["selection", "_internal"]) == ["selection"]


def test_pattern_skips_underscore_names_unless_it_starts_with_one():
    assert resolve_selector(Selector("any", "*"), ["selection", "_internal"]) == ["selection"]
    assert resolve_selector(Selector("any", "_*"), ["selection", "_internal"]) == ["_internal"]
    assert name_is_visible("*_main", "_sel_main") is False


def test_unmatched_selector_raises():
    with pytest.raises(
        SigmaConditionError, match=r"^selector '1 of filter_\*' matches no detection identifier$"
    ):
        resolve_selector(Selector("any", "filter_*"), ["selection"])
    with pytest.raises(
        SigmaConditionError, match="^selector 'all of them' matches no detection identifier$"
    ):
        resolve_selector(Selector("all", None), ["_internal"])
    with pytest.raises(SigmaConditionError, match="^selector '2 of x' matches no detection"):
        resolve_selector(Selector(2, "x"), ["selection"])
