import ipaddress
import re
from functools import lru_cache
from typing import Dict, List, Optional, Tuple

_FIELD_GETTERS = {
    "protocol":   lambda log: log.get("protocol", ""),
    "action":     lambda log: log.get("action", ""),
    "ip":         lambda log: log.get("ip", ""),
    "port":       lambda log: log.get("port", ""),
    "date":       lambda log: log.get("date", ""),
    "user":       lambda log: log.get("user", ""),
    "password":   lambda log: log.get("password", ""),
    "user-agent": lambda log: log.get("user-agent", ""),
    "path":       lambda log: log.get("path", ""),
    "cve":        lambda log: log.get("cve", ""),
    "kind":       lambda log: log.get("kind", ""),
    "client":     lambda log: log.get("client", ""),
    "bait":       lambda log: log.get("bait", ""),
    "body":       lambda log: log.get("body", ""),
    "sha256":     lambda log: log.get("sha256", ""),
    "file_type":  lambda log: log.get("file_type", ""),
    "status":     lambda log: log.get("status", ""),
    "sensor":      lambda log: log.get("sensor_id", ""),
    "sensor_id":   lambda log: log.get("sensor_id", ""),
}


def _hour_part(value: str) -> str:
    hour = str(value).lower().split(":")[0].strip()
    return hour.zfill(2) if hour.isdigit() else hour


def _match_hour(log_hour: str, search_value: str) -> bool:
    hour = _hour_part(search_value)
    return bool(hour) and _hour_part(log_hour) == hour


def _unquote(s: str) -> str:
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        return s[1:-1]
    return s


_FIELD_TERM_RE = re.compile(r'^([A-Za-z_][\w-]*):(.*)$', re.DOTALL)
_KNOWN_FIELDS = set(_FIELD_GETTERS) | {"hour"}


# field:value looks for the value anywhere in the field, field:=value for the whole field
def _split_value(raw: str) -> Tuple[str, bool]:
    exact = raw.startswith("=")
    return _unquote(raw[1:] if exact else raw), exact


# Asked again for every event that a rule reads
@lru_cache(maxsize=4096)
def _split_field_term(term: str) -> Optional[Tuple[str, str, bool]]:
    m = _FIELD_TERM_RE.match(term)
    if not m or m.group(1).lower() not in _KNOWN_FIELDS:
        return None
    return (m.group(1).lower(), *_split_value(m.group(2)))


def _is_full_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


_TEXT_FIELDS = ("protocol", "action", "ip", "date", "hour", "timestamp", "user", "password",
                "user-agent", "path", "cve", "sensor_id", "kind", "client", "bait",
                "body", "sha256", "file_type")
_NUMERIC_FIELDS = ("port", "status")
_SEARCHABLE_FIELDS = _TEXT_FIELDS + _NUMERIC_FIELDS


def _match_simple_term(log: Dict, term: str) -> bool:
    term = term.strip()
    if not term:
        return False

    fv = _split_field_term(term)
    if fv:
        field, value, exact = fv
        if not value:
            return False
        if field == "hour":
            return _match_hour(log.get("hour", ""), value)
        value = value.lower()
        actual = _FIELD_GETTERS[field](log)
        actual = "" if actual is None else str(actual).lower()
        if exact or (field == "ip" and _is_full_ip(value)):
            return actual == value
        return value in actual

    needle = _unquote(term).lower()
    if not needle:
        return False
    return any(needle in str(log.get(f) if log.get(f) is not None else "").lower()
               for f in _SEARCHABLE_FIELDS)


_KEYWORDS = {"AND", "OR", "NOT"}
MAX_DEPTH = 40


class QueryError(ValueError):
    pass


def _ends_keyword(ch: str) -> bool:
    return ch.isspace() or ch in '()!"'


def _tokenize(query: str) -> List[str]:
    tokens: List[str] = []
    n = len(query)
    i = 0
    while i < n:
        ch = query[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()!":
            tokens.append(ch)
            i += 1
            continue

        keyword = next(
            (kw for kw in _KEYWORDS
             if query[i:i + len(kw)].upper() == kw
             and (i + len(kw) == n or _ends_keyword(query[i + len(kw)]))),
            None,
        )
        if keyword:
            tokens.append(query[i:i + len(keyword)])
            i += len(keyword)
            continue

        end = -1
        j = i
        while j < n and not query[j].isspace() and query[j] not in '():"':
            j += 1
        if j > i and query.startswith((':"', ':="'), j):
            close = query.find('"', query.index('"', j) + 1)
            if close != -1:
                end = close + 1
        elif ch == '"':
            close = query.find('"', i + 1)
            if close != -1:
                end = close + 1

        if end == -1:
            end = i
            while end < n and not query[end].isspace() and query[end] not in "()":
                end += 1
        tokens.append(query[i:end])
        i = end
    return tokens


class _Parser:
    def __init__(self, tokens: List[str]):
        self.tokens = tokens
        self.pos = 0
        self.depth = 0

    def _peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _peek_upper(self) -> Optional[str]:
        tok = self._peek()
        return tok.upper() if tok is not None else None

    def _consume(self) -> Optional[str]:
        if self.pos < len(self.tokens):
            tok = self.tokens[self.pos]
            self.pos += 1
            return tok
        return None

    def parse_or(self) -> Tuple:
        nodes = [self.parse_and()]
        while self._peek_upper() == "OR":
            self._consume()
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else ("OR", *nodes)

    def parse_and(self) -> Tuple:
        nodes = [self.parse_factor()]
        while True:
            nxt = self._peek_upper()
            if nxt is None or nxt == ")" or nxt == "OR":
                break
            if nxt == "AND":
                self._consume()
            # else implicit AND between adjacent factors
            nodes.append(self.parse_factor())
        return nodes[0] if len(nodes) == 1 else ("AND", *nodes)

    def parse_factor(self) -> Tuple:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise QueryError(f"Query nested too deeply (max {MAX_DEPTH} levels)")
        try:
            return self._parse_factor()
        finally:
            self.depth -= 1

    def _parse_factor(self) -> Tuple:
        tok = self._peek()
        if tok is None:
            return ("TRUE",)
        upper = tok.upper()
        if upper == "NOT" or tok == "!":
            self._consume()
            inner = self.parse_factor()
            return ("NOT", inner)
        if tok == "(":
            self._consume()
            inner = self.parse_or()
            if self._peek() == ")":
                self._consume()
            return inner
        if upper in _KEYWORDS or tok == ")":
            self._consume()
            return ("TRUE",)
        self._consume()
        return ("TERM", tok)


def _eval(node: Tuple, log: Dict) -> bool:
    op = node[0]
    if op == "TRUE":
        return True
    if op == "TERM":
        return _match_simple_term(log, node[1])
    if op == "NOT":
        return not _eval(node[1], log)
    if op == "AND":
        return all(_eval(child, log) for child in node[1:])
    if op == "OR":
        return any(_eval(child, log) for child in node[1:])
    return False


@lru_cache(maxsize=256)
def compile_query(query: str) -> Tuple:
    if not query or not query.strip():
        return ("TRUE",)
    tokens = _tokenize(query)
    if not tokens:
        return ("TRUE",)
    parser = _Parser(tokens)
    tree = parser.parse_or()
    while parser._peek() is not None:
        if parser._peek() == ")":
            parser._consume()
            continue
        extra = parser.parse_or()
        tree = (*tree, extra) if tree[0] == "AND" else ("AND", tree, extra)
    return tree


def _has_gap(node: Tuple) -> bool:
    return node[0] == "TRUE" or (node[0] != "TERM" and any(_has_gap(child) for child in node[1:]))


# compile_query reads a query that is still being typed ("a AND (") by ignoring what is
# missing. A detection rule written that way would match more events than intended
def is_complete(query: str) -> bool:
    tokens = _tokenize(query)
    depth = 0
    for token in tokens:
        depth += (token == "(") - (token == ")")
        if depth < 0:
            return False
    return depth == 0 and not _has_gap(compile_query(query))


def _terms(node: Tuple) -> List[str]:
    if node[0] == "TERM":
        return [node[1].strip()]
    return [term for child in node[1:] for term in _terms(child)]


# The search accepts anything: this says when a query does not mean what it seems to
def query_notice(query: str) -> Optional[str]:
    if not query.strip():
        return None
    if query.count('"') % 2:
        return 'A quote is not closed: the text after it is searched word by word'
    if not is_complete(query):
        return "This query is incomplete (a term or a parenthesis is missing): it can match more events than intended"
    for term in _terms(compile_query(query)):
        m = _FIELD_TERM_RE.match(term)
        if not m or m.group(2).startswith("//"):
            continue
        field = m.group(1)[:40]
        if field.lower() not in _KNOWN_FIELDS:
            return f"'{field}' is not a field: '{term[:80]}' is searched as plain text"
        if not _split_value(m.group(2))[0]:
            return f"'{field}:' has no value: it matches nothing"
    return None


_MATCH_NOTHING = {"_id": {"$in": []}}
_MONGO_FIELDS = {
    "protocol": "protocol", "action": "action", "ip": "ip", "date": "date",
    "user": "user", "password": "password", "user-agent": "user-agent", "path": "path", "cve": "cve", "kind": "kind",
    "client": "client", "bait": "bait", "body": "body", "sha256": "sha256", "file_type": "file_type",
    "sensor": "sensor_id", "sensor_id": "sensor_id",
}


# \z and not $, which also accepts a line break at the end
def _pattern(value: str, exact: bool) -> str:
    return rf"\A{re.escape(value)}\z" if exact else re.escape(value)


def _contains(field: str, value: str, exact: bool = False) -> Dict:
    return {field: {"$regex": _pattern(value, exact), "$options": "i"}}


def _numeric_contains(value: str, field: str = "port", exact: bool = False) -> Dict:
    return {"$expr": {"$regexMatch": {
        "input": {"$toString": {"$ifNull": [f"${field}", ""]}},
        "regex": _pattern(value, exact), "options": "i",
    }}}


def _term_to_mongo(term: str) -> Dict:
    term = term.strip()
    if not term:
        return _MATCH_NOTHING
    fv = _split_field_term(term)
    if fv:
        field, value, exact = fv
        if not value:
            return _MATCH_NOTHING
        if field == "hour":
            hour = _hour_part(value)
            if not hour:
                return _MATCH_NOTHING
            return {"hour": {"$regex": f"^{re.escape(hour)}(:|$)", "$options": "i"}}
        if field in _NUMERIC_FIELDS:
            return _numeric_contains(value, field, exact)
        target = _MONGO_FIELDS.get(field)
        if target is None:
            return _MATCH_NOTHING
        return _contains(target, value, exact or (field == "ip" and _is_full_ip(value)))
    needle = _unquote(term)
    if not needle:
        return _MATCH_NOTHING
    return {"$or": [_contains(f, needle) for f in _TEXT_FIELDS]
            + [_numeric_contains(needle, f) for f in _NUMERIC_FIELDS]}


def _node_to_mongo(node: Tuple) -> Dict:
    op = node[0]
    if op == "TRUE":
        return {}
    if op == "TERM":
        return _term_to_mongo(node[1])
    if op == "NOT":
        return {"$nor": [_node_to_mongo(node[1])]}
    if op in ("AND", "OR"):
        return {f"${op.lower()}": [_node_to_mongo(child) for child in node[1:]]}
    return _MATCH_NOTHING


def to_mongo(query: str) -> Dict:
    return _node_to_mongo(compile_query(query or ""))


def search_terms(query: str) -> List[str]:
    out: List[str] = []

    def walk(node: Tuple) -> None:
        if node[0] == "TERM":
            fv = _split_field_term(node[1].strip())
            out.append(fv[1].lower() if fv else _unquote(node[1].strip()))
        else:
            for child in node[1:]:
                walk(child)

    walk(compile_query(query or ""))
    return [t for t in out if t]
