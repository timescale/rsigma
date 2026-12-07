import json
import os
import re
import subprocess
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from sigma.exceptions import SigmaConditionError

from sigma.backends.rsigma._condition import (
    And,
    Ident,
    Not,
    Or,
    Selector,
    condition_to_text,
    parse_condition,
)


def test_precedence_not_and_or():
    assert parse_condition("not a and b or c") == Or(
        (And((Not(Ident("a")), Ident("b"))), Ident("c"))
    )


def test_left_associative_flattening():
    assert parse_condition("a and b and c") == And((Ident("a"), Ident("b"), Ident("c")))
    assert parse_condition("a or b or c") == Or((Ident("a"), Ident("b"), Ident("c")))


def test_keywords_are_whole_words():
    assert parse_condition("and_filter and or_filter") == And(
        (Ident("and_filter"), Ident("or_filter"))
    )
    assert parse_condition("not_them") == Ident("not_them")


def test_selectors_any_all_count_them():
    assert parse_condition("any of selection_*") == Selector("any", "selection_*")
    assert parse_condition("all of them") == Selector("all", None)
    assert parse_condition("2 of sel_*") == Selector(2, "sel_*")
    assert parse_condition("1 of them") == Selector("any", None)


def test_zero_count_rejected():
    with pytest.raises(SigmaConditionError, match="selector count must be at least 1"):
        parse_condition("0 of selection_*")


def test_grammar_is_ascii_only():
    with pytest.raises(SigmaConditionError, match="unexpected '²' at column 1"):
        parse_condition("² of sel*")
    with pytest.raises(SigmaConditionError, match="unexpected 'é' at column 2"):
        parse_condition("sélection")
    with pytest.raises(SigmaConditionError, match="unexpected '\u00a0' at column 2"):
        parse_condition("a\u00a0and b")


def test_error_column():
    with pytest.raises(SigmaConditionError, match="unexpected end of condition"):
        parse_condition("a and")
    with pytest.raises(SigmaConditionError, match="unexpected 'b' at column 3"):
        parse_condition("a b")
    with pytest.raises(SigmaConditionError, match="unexpected 'and' at column 1"):
        parse_condition("and")
    with pytest.raises(SigmaConditionError, match=re.escape("unexpected ')' at column 4")):
        parse_condition("(a))")
    with pytest.raises(SigmaConditionError, match=re.escape("unexpected '*' at column 10")):
        parse_condition("a and sel*")


def _normalize(node):
    if isinstance(node, Not):
        return Not(_normalize(node.arg))
    if isinstance(node, And):
        args = []
        for arg in node.args:
            value = _normalize(arg)
            if isinstance(value, And):
                args.extend(value.args)
            else:
                args.append(value)
        return And(tuple(args))
    if isinstance(node, Or):
        args = []
        for arg in node.args:
            value = _normalize(arg)
            if isinstance(value, Or):
                args.extend(value.args)
            else:
                args.append(value)
        return Or(tuple(args))
    return node


_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
_IDENT_CHARS = st.sampled_from(_LETTERS + "_-")
_PATTERN_CHARS = st.sampled_from(_LETTERS + "0123456789_-*")
_KEYWORDS = {"and", "or", "not", "all", "any", "of", "them"}


def _ident():
    return st.text(_IDENT_CHARS, min_size=1).filter(lambda text: text not in _KEYWORDS).map(Ident)


def _pattern():
    return st.one_of(
        st.none(),
        st.text(_PATTERN_CHARS, min_size=1).filter(lambda text: text not in _KEYWORDS),
    )


_leaf = st.one_of(_ident(), st.builds(Selector, st.sampled_from(["any", "all"]), _pattern()))
_node = st.recursive(
    _leaf,
    lambda children: st.one_of(
        st.builds(Not, children),
        st.lists(children, min_size=2, max_size=4).map(lambda items: And(tuple(items))),
        st.lists(children, min_size=2, max_size=4).map(lambda items: Or(tuple(items))),
    ),
)


@settings(max_examples=100)
@given(_node)
def test_hypothesis_round_trip(node):
    node = _normalize(node)
    assert parse_condition(condition_to_text(node)) == node


def _repo_root():
    return Path(__file__).resolve().parents[3]


def _condition_strings():
    root = _repo_root()
    texts = []
    seeds = root / "fuzz" / "seeds" / "fuzz_condition"
    if seeds.is_dir():
        for path in sorted(seeds.iterdir()):
            text = path.read_text().strip()
            if text:
                texts.append(text)
    fixtures = root / "crates" / "rsigma-cli" / "tests" / "fixtures" / "rule_lower"
    if fixtures.is_dir():
        import yaml

        for path in sorted(fixtures.glob("*.yml")):
            for document in yaml.safe_load_all(path.read_text()):
                if isinstance(document, dict) and "detection" in document:
                    condition = document["detection"].get("condition")
                    if isinstance(condition, str):
                        texts.append(condition)
    return texts


def _rsigma_ast(node):
    if isinstance(node, Ident):
        return {"Identifier": node.name}
    if isinstance(node, Selector):
        quantifier = (
            "Any"
            if node.quantifier in ("any", 1)
            else "All"
            if node.quantifier == "all"
            else {"Count": node.quantifier}
        )
        pattern = "Them" if node.pattern is None else {"Pattern": node.pattern}
        return {"Selector": {"quantifier": quantifier, "pattern": pattern}}
    if isinstance(node, Not):
        return {"Not": _rsigma_ast(node.arg)}
    if isinstance(node, And):
        return {"And": [_rsigma_ast(arg) for arg in node.args]}
    if isinstance(node, Or):
        return {"Or": [_rsigma_ast(arg) for arg in node.args]}
    raise TypeError(f"unknown node {node!r}")


@pytest.mark.cli
def test_matches_rsigma_condition_ast():
    binary = os.environ.get("RSIGMA_BIN")
    if not binary:
        pytest.skip("RSIGMA_BIN is not set")
    texts = _condition_strings()
    assert texts
    for text in texts:
        result = subprocess.run(
            [binary, "rule", "condition", text, "--output-format", "json"],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            assert "nesting exceeds maximum depth" in result.stderr, (text, result.stderr)
            continue
        expected = json.loads(result.stdout)
        actual = _rsigma_ast(parse_condition(text))
        assert actual == expected, text
