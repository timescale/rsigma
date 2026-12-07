"""The rsigma condition grammar, parsed without pySigma's parser."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TypeAlias

from sigma.exceptions import SigmaConditionError


@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Selector:
    quantifier: str | int
    pattern: str | None


@dataclass(frozen=True)
class Not:
    arg: CondNode


@dataclass(frozen=True)
class And:
    args: tuple[CondNode, ...]


@dataclass(frozen=True)
class Or:
    args: tuple[CondNode, ...]


CondNode: TypeAlias = Ident | Selector | Not | And | Or

_KEYWORDS = {"and", "or", "not", "all", "any", "of", "them"}
_WHITESPACE = frozenset(" \t\n")
_DIGITS = frozenset("0123456789")
_PATTERN_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-*")


def _tokenize(text: str) -> list[tuple[str, int]]:
    tokens: list[tuple[str, int]] = []
    index = 0
    while index < len(text):
        char = text[index]
        if char in _WHITESPACE:
            index += 1
            continue
        if char in "()":
            tokens.append((char, index))
            index += 1
            continue
        start = index
        while index < len(text) and text[index] in _PATTERN_CHARS:
            index += 1
        if start == index:
            raise SigmaConditionError(
                f"condition '{text}': unexpected '{text[index]}' at column {index + 1}"
            )
        tokens.append((text[start:index], start))
    return tokens


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens = _tokenize(text)
        self.position = 0

    def peek(self) -> str | None:
        if self.position >= len(self.tokens):
            return None
        return self.tokens[self.position][0]

    def take(self) -> tuple[str, int]:
        if self.position >= len(self.tokens):
            raise SigmaConditionError(f"condition '{self.text}': unexpected end of condition")
        token = self.tokens[self.position]
        self.position += 1
        return token

    def parse(self) -> CondNode:
        node = self.parse_or()
        if self.position != len(self.tokens):
            token, column = self.tokens[self.position]
            raise SigmaConditionError(
                f"condition '{self.text}': unexpected '{token}' at column {column + 1}"
            )
        return node

    def parse_or(self) -> CondNode:
        args = [self.parse_and()]
        while self.peek() == "or":
            self.take()
            args.append(self.parse_and())
        if len(args) == 1:
            return args[0]
        flattened: list[CondNode] = []
        for arg in args:
            if isinstance(arg, Or):
                flattened.extend(arg.args)
            else:
                flattened.append(arg)
        return Or(tuple(flattened))

    def parse_and(self) -> CondNode:
        args = [self.parse_not()]
        while self.peek() == "and":
            self.take()
            args.append(self.parse_not())
        if len(args) == 1:
            return args[0]
        flattened: list[CondNode] = []
        for arg in args:
            if isinstance(arg, And):
                flattened.extend(arg.args)
            else:
                flattened.append(arg)
        return And(tuple(flattened))

    def parse_not(self) -> CondNode:
        if self.peek() == "not":
            self.take()
            return Not(self.parse_not())
        return self.parse_primary()

    def parse_primary(self) -> CondNode:
        token = self.peek()
        if token is None:
            raise SigmaConditionError(f"condition '{self.text}': unexpected end of condition")
        if token == "(":
            self.take()
            node = self.parse_or()
            if self.peek() != ")":
                raise SigmaConditionError(f"condition '{self.text}': unexpected end of condition")
            self.take()
            return node
        if token == ")":
            _, column = self.take()
            raise SigmaConditionError(
                f"condition '{self.text}': unexpected ')' at column {column + 1}"
            )
        quantifier = self.quantifier()
        if quantifier is not None:
            return self.parse_selector(quantifier)
        name, column = self.take()
        if name in _KEYWORDS:
            raise SigmaConditionError(
                f"condition '{self.text}': unexpected '{name}' at column {column + 1}"
            )
        if "*" in name:
            raise SigmaConditionError(
                f"condition '{self.text}': unexpected '*' at column {column + name.index('*') + 1}"
            )
        return Ident(name)

    def quantifier(self) -> str | int | None:
        token = self.peek()
        if token is None:
            return None
        if token in ("any", "all"):
            return token
        if set(token) <= _DIGITS:
            value = int(token)
            if value < 1:
                raise SigmaConditionError("selector count must be at least 1")
            return "any" if value == 1 else value
        return None

    def parse_selector(self, quantifier: str | int) -> Selector:
        self.take()
        if self.peek() != "of":
            token = self.peek()
            if token is None:
                raise SigmaConditionError(f"condition '{self.text}': unexpected end of condition")
            column = self.tokens[self.position][1]
            raise SigmaConditionError(
                f"condition '{self.text}': unexpected '{token}' at column {column + 1}"
            )
        self.take()
        if self.peek() == "them":
            self.take()
            return Selector(quantifier, None)
        if self.peek() is None:
            raise SigmaConditionError(f"condition '{self.text}': unexpected end of condition")
        pattern, column = self.take()
        if pattern in _KEYWORDS:
            raise SigmaConditionError(
                f"condition '{self.text}': unexpected '{pattern}' at column {column + 1}"
            )
        return Selector(quantifier, pattern)


def parse_condition(text: str) -> CondNode:
    return _Parser(text).parse()


def condition_to_text(node: CondNode) -> str:
    if isinstance(node, Ident):
        return node.name
    if isinstance(node, Selector):
        pattern = "them" if node.pattern is None else node.pattern
        return f"{node.quantifier} of {pattern}"
    if isinstance(node, Not):
        return f"not ({condition_to_text(node.arg)})"
    if isinstance(node, And):
        return "(" + " and ".join(condition_to_text(arg) for arg in node.args) + ")"
    if isinstance(node, Or):
        return "(" + " or ".join(condition_to_text(arg) for arg in node.args) + ")"
    raise TypeError(f"unknown condition node {node!r}")
