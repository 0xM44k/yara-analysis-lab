"""A small, validated detection-rule engine.

Supported on purpose, and nothing else:
  rule, meta, text strings, hex bytes, ??, bounded jumps, nocase, wide,
  and / or / not, filesize, entropy, N of them, and pe.imports("Name").

There is no regex, no loop, and no module that can execute a sample.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from yara_lab.entropy import shannon_entropy
from yara_lab.errors import ParseError, SafetyError
from yara_lab.indicators import normalize_api

_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_STRING_ID = re.compile(r"\$[A-Za-z0-9_]+")


@dataclass
class StringDef:
    ident: str
    kind: str
    text: bytes = b""
    hex_pattern: list[tuple] = field(default_factory=list)
    nocase: bool = False
    wide: bool = False
    ascii: bool = True


@dataclass
class Rule:
    name: str
    meta: dict[str, str | int]
    strings: list[StringDef]
    condition: tuple
    line: int


@dataclass
class RuleMatch:
    rule: str
    meta: dict[str, str | int]
    strings: list[dict[str, object]]


def compile_rules(source: str, *, max_jump: int = 16) -> list[Rule]:
    if len(source.encode("utf-8")) > 1_000_000:
        raise ParseError("rule source exceeds 1MB")
    tokens = _lex(source)
    return _parse(tokens, max_jump=max_jump)


def scan(
    rules: list[Rule],
    data: bytes,
    *,
    import_names: list[str] | None = None,
    max_steps: int = 5_000_000,
) -> list[RuleMatch]:
    imports = {normalize_api(name) for name in (import_names or [])}
    entropy = shannon_entropy(data)
    matches: list[RuleMatch] = []
    for rule in rules:
        hits = []
        hit_map: dict[str, bool] = {}
        steps = 0
        for definition in rule.strings:
            offset, steps = _find_string(definition, data, steps, max_steps)
            hit_map[definition.ident] = offset is not None
            if offset is not None:
                hits.append({"id": definition.ident, "offset": offset})
        if _eval(rule.condition, hit_map, len(data), entropy, imports):
            matches.append(RuleMatch(rule=rule.name, meta=dict(rule.meta), strings=hits))
    return matches


def _find_string(definition: StringDef, data: bytes, steps: int, max_steps: int) -> tuple[int | None, int]:
    if definition.kind == "text":
        found = _find_text(definition, data)
        return found, steps + 1
    return _find_hex(definition.hex_pattern, data, steps, max_steps)


def _find_text(definition: StringDef, data: bytes) -> int | None:
    candidates = []
    if definition.ascii:
        candidates.append(("ascii", definition.text))
    if definition.wide:
        candidates.append(("wide", definition.text))
    for kind, needle in candidates:
        if kind == "ascii":
            haystack = data.lower() if definition.nocase else data
            probe = needle.lower() if definition.nocase else needle
            offset = haystack.find(probe)
            if offset >= 0:
                return offset
        else:
            offset = _find_wide(data, needle, definition.nocase)
            if offset >= 0:
                return offset
    return None


def _find_wide(data: bytes, needle: bytes, nocase: bool) -> int:
    if not needle:
        return -1
    target = needle.lower() if nocase else needle
    last = len(data) - (len(target) * 2)
    for start in range(max(0, last) + 1):
        matched = True
        for index, value in enumerate(target):
            pos = start + index * 2
            if pos + 1 >= len(data) or data[pos + 1] != 0:
                matched = False
                break
            current = data[pos]
            if nocase and 65 <= current <= 90:
                current += 32
            if current != value:
                matched = False
                break
        if matched:
            return start
    return -1


def _find_hex(pattern: list[tuple], data: bytes, steps: int, max_steps: int) -> tuple[int | None, int]:
    if pattern and all(item[0] == "byte" and item[1] is not None for item in pattern):
        needle = bytes(item[1] for item in pattern)
        offset = data.find(needle)
        return (offset if offset >= 0 else None), steps + 1
    if not any(item[0] == "jump" for item in pattern):
        width = len(pattern)
        for start in range(max(0, len(data) - width) + 1):
            steps += 1
            if steps > max_steps:
                raise SafetyError("hex matcher exceeded max_steps")
            if all(pattern[index][1] is None or data[start + index] == pattern[index][1] for index in range(width)):
                return start, steps
        return None, steps

    def walk(pos: int, index: int, budget: int) -> tuple[int | None, int]:
        budget += 1
        if budget > max_steps:
            raise SafetyError("hex matcher exceeded max_steps")
        if index == len(pattern):
            return pos, budget
        kind = pattern[index]
        if kind[0] == "jump":
            for skip in range(kind[1], kind[2] + 1):
                found, budget = walk(pos + skip, index + 1, budget)
                if found is not None:
                    return found, budget
            return None, budget
        if pos >= len(data):
            return None, budget
        if kind[1] is not None and data[pos] != kind[1]:
            return None, budget
        return walk(pos + 1, index + 1, budget)

    for start in range(len(data) + 1):
        found, steps = walk(start, 0, steps)
        if found is not None:
            return start, steps
    return None, steps


def _eval(
    node: tuple,
    hits: dict[str, bool],
    size: int,
    entropy: float,
    imports: set[str],
) -> bool:
    kind = node[0]
    if kind == "bool":
        return bool(node[1])
    if kind == "and":
        return _eval(node[1], hits, size, entropy, imports) and _eval(node[2], hits, size, entropy, imports)
    if kind == "or":
        return _eval(node[1], hits, size, entropy, imports) or _eval(node[2], hits, size, entropy, imports)
    if kind == "not":
        return not _eval(node[1], hits, size, entropy, imports)
    if kind == "str":
        return bool(hits.get(node[1], False))
    if kind == "of":
        values = list(hits.values())
        if node[1] == "all":
            return bool(values) and all(values)
        if node[1] == "any":
            return any(values)
        return sum(1 for value in values if value) >= int(node[1])
    if kind == "filesize":
        return _compare(size, node[1], node[2])
    if kind == "entropy":
        return _compare(entropy, node[1], node[2])
    if kind == "imports":
        return normalize_api(node[1]) in imports
    raise ParseError(f"unknown condition node {kind}")


def _compare(left: float, op: str, right: float) -> bool:
    if op == "<":
        return left < right
    if op == "<=":
        return left <= right
    if op == ">":
        return left > right
    if op == ">=":
        return left >= right
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    raise ParseError(f"unknown operator {op}")


def _lex(source: str) -> list[tuple]:
    tokens: list[tuple] = []
    index = 0
    line = 1
    length = len(source)
    while index < length:
        char = source[index]
        if char == "\n":
            line += 1
            index += 1
            continue
        if char.isspace():
            index += 1
            continue
        if char == "#":
            while index < length and source[index] != "\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and source[index + 1] == "/":
            while index < length and source[index] != "\n":
                index += 1
            continue
        if char == "/" and index + 1 < length and source[index + 1] == "*":
            index += 2
            while index + 1 < length and not (source[index] == "*" and source[index + 1] == "/"):
                if source[index] == "\n":
                    line += 1
                index += 1
            if index + 1 >= length:
                raise ParseError(f"unterminated comment at line {line}")
            index += 2
            continue
        if char == "{" and tokens and tokens[-1][0] == "EQ":
            end = source.find("}", index + 1)
            if end < 0:
                raise ParseError(f"unterminated hex string at line {line}")
            tokens.append(("HEX", source[index + 1 : end], line))
            line += source[index:end].count("\n")
            index = end + 1
            continue
        if char == '"':
            text, index, line = _read_string(source, index + 1, line)
            tokens.append(("STRING", text, line))
            continue
        simple = {
            "{": "LBRACE",
            "}": "RBRACE",
            "(": "LPAREN",
            ")": "RPAREN",
            ",": "COMMA",
            ":": "COLON",
            "=": "EQ",
        }
        if char in simple:
            tokens.append((simple[char], char, line))
            index += 1
            continue
        if char == ".":
            tokens.append(("DOT", ".", line))
            index += 1
            continue
        if char == "$":
            match = _STRING_ID.match(source, index)
            if not match:
                raise ParseError(f"bad string identifier at line {line}")
            tokens.append(("SID", match.group(), line))
            index = match.end()
            continue
        if char in "<>!":
            if index + 1 < length and source[index + 1] == "=":
                tokens.append(("OP", source[index : index + 2], line))
                index += 2
            elif char == "!":
                raise ParseError(f"expected != at line {line}")
            else:
                tokens.append(("OP", char, line))
                index += 1
            continue
        if char.isdigit():
            start = index
            index += 1
            while index < length and (source[index].isdigit() or source[index] == "."):
                index += 1
            raw = source[start:index]
            if index < length and source[index].isalpha():
                raise ParseError(f"numeric suffixes are not supported near {raw!r} at line {line}")
            try:
                number: int | float = float(raw) if "." in raw else int(raw)
            except ValueError as exc:
                raise ParseError(f"bad number {raw!r} at line {line}") from exc
            tokens.append(("NUMBER", number, line))
            continue
        match = _IDENT.match(source, index)
        if not match:
            raise ParseError(f"unexpected character {char!r} at line {line}")
        word = match.group()
        keywords = {
            "rule": "RULE",
            "meta": "META",
            "strings": "STRINGS",
            "condition": "CONDITION",
            "and": "AND",
            "or": "OR",
            "not": "NOT",
            "of": "OF",
            "them": "THEM",
            "all": "ALL",
            "any": "ANY",
            "filesize": "FILESIZE",
            "entropy": "ENTROPY",
            "pe": "PE",
            "true": "TRUE",
            "false": "FALSE",
            "nocase": "MOD",
            "wide": "MOD",
            "ascii": "MOD",
        }
        tokens.append((keywords.get(word, "IDENT"), word, line))
        index = match.end()
    tokens.append(("EOF", "", line))
    return tokens


def _read_string(source: str, index: int, line: int) -> tuple[bytes, int, int]:
    chars = bytearray()
    while index < len(source):
        char = source[index]
        if char == "\n":
            line += 1
        if char == '"':
            return bytes(chars), index + 1, line
        if char == "\\":
            index += 1
            if index >= len(source):
                raise ParseError(f"bad escape at line {line}")
            escaped = source[index]
            mapping = {"n": b"\n", "t": b"\t", "\\": b"\\", '"': b'"'}
            if escaped in mapping:
                chars.extend(mapping[escaped])
            elif escaped == "x":
                hex_digits = source[index + 1 : index + 3]
                if len(hex_digits) != 2 or any(c not in "0123456789abcdefABCDEF" for c in hex_digits):
                    raise ParseError(f"bad hex escape at line {line}")
                chars.append(int(hex_digits, 16))
                index += 2
            else:
                raise ParseError(f"unsupported escape \\{escaped} at line {line}")
        elif ord(char) < 128:
            chars.append(ord(char))
        else:
            raise ParseError(f"only ASCII string literals are supported at line {line}")
        index += 1
    raise ParseError(f"unterminated string at line {line}")


class _Parser:
    def __init__(self, tokens: list[tuple], max_jump: int) -> None:
        self.tokens = tokens
        self.max_jump = max_jump
        self.index = 0

    def peek(self) -> tuple:
        return self.tokens[self.index]

    def pop(self) -> tuple:
        token = self.peek()
        if token[0] == "EOF":
            raise ParseError("unexpected end of rules")
        self.index += 1
        return token

    def accept(self, kind: str, value: str | None = None) -> tuple | None:
        token = self.peek()
        if token[0] != kind:
            return None
        if value is not None and token[1] != value:
            return None
        self.index += 1
        return token

    def expect(self, kind: str, value: str | None = None) -> tuple:
        token = self.accept(kind, value)
        if token is None:
            found = self.peek()
            raise ParseError(f"expected {kind} at line {found[2]}, found {found[0]}")
        return token


def _parse(tokens: list[tuple], max_jump: int) -> list[Rule]:
    parser = _Parser(tokens, max_jump)
    rules: list[Rule] = []
    names: set[str] = set()
    while parser.peek()[0] != "EOF":
        rule = _parse_rule(parser)
        if rule.name in names:
            raise ParseError(f"duplicate rule name {rule.name}")
        names.add(rule.name)
        rules.append(rule)
    if not rules:
        raise ParseError("no rules found")
    return rules


def _parse_rule(parser: _Parser) -> Rule:
    rule_token = parser.expect("RULE")
    name = parser.expect("IDENT")[1]
    parser.expect("LBRACE")
    meta: dict[str, str | int] = {}
    strings: list[StringDef] = []
    condition = None
    while parser.peek()[0] != "RBRACE":
        kind = parser.peek()[0]
        if kind == "META":
            meta = _parse_meta(parser)
        elif kind == "STRINGS":
            strings = _parse_strings(parser)
        elif kind == "CONDITION":
            condition = _parse_condition(parser, strings)
        else:
            raise ParseError(f"unexpected token in rule at line {parser.peek()[2]}")
    parser.expect("RBRACE")
    if condition is None:
        raise ParseError(f"rule {name} is missing a condition at line {rule_token[2]}")
    return Rule(name=name, meta=meta, strings=strings, condition=condition, line=rule_token[2])


def _parse_meta(parser: _Parser) -> dict[str, str | int]:
    parser.expect("META")
    parser.expect("COLON")
    meta: dict[str, str | int] = {}
    while parser.peek()[0] == "IDENT":
        key = parser.pop()[1]
        parser.expect("EQ")
        value_token = parser.peek()
        if value_token[0] == "STRING":
            meta[key] = parser.pop()[1].decode("ascii")
        elif value_token[0] == "NUMBER" and isinstance(value_token[1], int):
            meta[key] = parser.pop()[1]
        else:
            raise ParseError(f"meta values must be strings or integers at line {value_token[2]}")
    return meta


def _parse_strings(parser: _Parser) -> list[StringDef]:
    parser.expect("STRINGS")
    parser.expect("COLON")
    definitions: list[StringDef] = []
    seen: set[str] = set()
    while parser.peek()[0] == "SID":
        ident = parser.pop()[1]
        if ident in seen:
            raise ParseError(f"duplicate string id {ident}")
        seen.add(ident)
        parser.expect("EQ")
        current = parser.peek()
        if current[0] == "STRING":
            text = parser.pop()[1]
            nocase = False
            wide = False
            ascii_flag = False
            while parser.peek()[0] == "MOD":
                modifier = parser.pop()[1]
                if modifier == "nocase":
                    nocase = True
                elif modifier == "wide":
                    wide = True
                elif modifier == "ascii":
                    ascii_flag = True
            if not wide and not ascii_flag:
                ascii_flag = True
            if not text.isascii():
                raise ParseError(f"string {ident} must be ASCII")
            definitions.append(
                StringDef(ident=ident, kind="text", text=text, nocase=nocase, wide=wide, ascii=ascii_flag)
            )
        elif current[0] == "HEX":
            pattern = _parse_hex(current[1], current[2], parser.max_jump)
            parser.pop()
            definitions.append(StringDef(ident=ident, kind="hex", hex_pattern=pattern, ascii=False))
        else:
            raise ParseError(f"expected a string or hex pattern at line {current[2]}")
    return definitions


def _parse_hex(body: str, line: int, max_jump: int) -> list[tuple]:
    parts = body.replace(",", " ").split()
    if not parts:
        raise ParseError(f"empty hex pattern at line {line}")
    pattern = []
    for part in parts:
        if part == "??":
            pattern.append(("byte", None))
        elif re.fullmatch(r"[0-9A-Fa-f]{2}", part):
            pattern.append(("byte", int(part, 16)))
        else:
            match = re.fullmatch(r"\[(\d+)(?:-(\d+))?\]", part)
            if not match:
                raise ParseError(f"bad hex token {part!r} at line {line}")
            low = int(match.group(1))
            high = int(match.group(2) or match.group(1))
            if high < low or high > max_jump:
                raise ParseError(f"hex jump {part} exceeds the configured maximum at line {line}")
            pattern.append(("jump", low, high))
    return pattern


def _parse_condition(parser: _Parser, strings: list[StringDef]) -> tuple:
    parser.expect("CONDITION")
    parser.expect("COLON")
    node = _parse_or(parser)
    known = {item.ident for item in strings}
    _check_ids(node, known)
    return node


def _check_ids(node: tuple, known: set[str]) -> None:
    if node[0] == "str" and node[1] not in known:
        raise ParseError(f"condition references undefined string {node[1]}")
    if node[0] in {"and", "or"}:
        _check_ids(node[1], known)
        _check_ids(node[2], known)
    elif node[0] == "not":
        _check_ids(node[1], known)


def _parse_or(parser: _Parser) -> tuple:
    node = _parse_and(parser)
    while parser.accept("OR"):
        node = ("or", node, _parse_and(parser))
    return node


def _parse_and(parser: _Parser) -> tuple:
    node = _parse_not(parser)
    while parser.accept("AND"):
        node = ("and", node, _parse_not(parser))
    return node


def _parse_not(parser: _Parser) -> tuple:
    if parser.accept("NOT"):
        return ("not", _parse_not(parser))
    return _parse_primary(parser)


def _parse_primary(parser: _Parser) -> tuple:
    token = parser.peek()
    if parser.accept("LPAREN"):
        node = _parse_or(parser)
        parser.expect("RPAREN")
        return node
    if parser.accept("TRUE"):
        return ("bool", True)
    if parser.accept("FALSE"):
        return ("bool", False)
    if token[0] in {"FILESIZE", "ENTROPY"}:
        metric = parser.pop()[0].lower()
        op = parser.expect("OP")[1]
        number = parser.expect("NUMBER")[1]
        return (metric, op, float(number))
    if token[0] == "SID":
        return ("str", parser.pop()[1])
    if token[0] in {"ALL", "ANY"} or token[0] == "NUMBER":
        quantifier: str | int
        if parser.accept("ALL"):
            quantifier = "all"
        elif parser.accept("ANY"):
            quantifier = "any"
        else:
            quantifier = parser.expect("NUMBER")[1]
            if not isinstance(quantifier, int) or quantifier < 1:
                raise ParseError(f"invalid quantifier at line {token[2]}")
        parser.expect("OF")
        them = parser.accept("THEM")
        if them is None:
            raise ParseError(
                f"only 'of them' quantifiers are supported at line {parser.peek()[2]}"
            )
        return ("of", quantifier)
    if parser.accept("PE"):
        parser.expect("DOT")
        parser.expect("IDENT", "imports")
        parser.expect("LPAREN")
        name = parser.expect("STRING")[1].decode("ascii")
        parser.expect("RPAREN")
        if not name:
            raise ParseError("pe.imports requires a name")
        return ("imports", name)
    raise ParseError(f"unexpected condition token {token[0]} at line {token[2]}")
