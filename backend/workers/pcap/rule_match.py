"""Run the name rules of a Suricata-format rule file (domains, TLS server names, certificates) over what a capture showed.

shortcut: a rule's addresses and ports ($HOME_NET and so on) are not checked, so the few rules meant only for internal
devices also fire on external ones. Check them when a HOME_NET setting exists.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterator

from services.attack_reference import technique_of
import regex  # the standard library's re cannot be stopped once a pattern starts backtracking

BUFFERS = {"dns.query": "dns.query", "dns_query": "dns.query", "tls.sni": "tls.sni", "tls_sni": "tls.sni",
           "tls.cert_subject": "tls.cert_subject", "tls.cert_issuer": "tls.cert_issuer",
           "tls.cert_serial": "tls.cert_serial"}
_DESCRIPTIVE = {"msg", "sid", "rev", "gid", "classtype", "reference", "metadata", "priority", "target", "flow",
                "fast_pattern"}
_HEAD = re.compile(r"^alert\s+[^(]*\((.*)\)\s*$")
_OPTION = re.compile(r'\s*([A-Za-z0-9_.\-]+)\s*(?::((?:"(?:\\.|[^"\\])*"|\\.|[^;"\\])*))?;')
_SEVERITY = {"critical": "critical", "major": "high", "minor": "low", "informational": "info"}
_PCRE_FLAGS = {"i": regex.IGNORECASE, "s": regex.DOTALL, "m": regex.MULTILINE, "x": regex.VERBOSE}
_PCRE_SECONDS = 0.05
_MAX_VALUE = 1024  # a DNS name is at most 253 characters; certificate subjects are not much longer
_MAX_TRIES = 200   # placements of one rule's patterns in one value
_MAX_LINE = 16_384  # the longest real rule is about 3,000 characters; option parsing slows badly on junk


class Unsupported(ValueError):
    """The rule needs something this matcher does not do, so none of it is run."""


@dataclass
class Step:
    text: str = ""                    # content bytes as latin-1, lowercased when nocase
    expression: regex.Pattern | None = None
    negated: bool = False
    nocase: bool = False
    startswith: bool = False
    endswith: bool = False
    relative: bool = False            # pcre /R
    offset: int = 0
    depth: int | None = None
    distance: int | None = None
    within: int | None = None
    followed: bool | None = None      # isdataat:1,relative (True) or !1,relative (False)


@dataclass
class Part:
    buffer: str
    dotprefix: bool = False
    size: tuple[int, int] | None = None
    steps: list[Step] = field(default_factory=list)


@dataclass
class Rule:
    sid: int
    msg: str
    classtype: str
    severity: str
    parts: list[Part]
    anchor: tuple[str, str]           # (buffer, lowercased text that any matching value contains)
    technique: str | None = None      # ATT&CK id from the rule's own metadata (ET Open names one on most rules)


def _bytes(value: str) -> str:
    """A content value with its |hex| runs and backslash escapes resolved."""
    out = []
    for index, piece in enumerate(value.strip().strip('"').split("|")):
        out.append(bytes.fromhex(piece).decode("latin-1") if index % 2 else
                   re.sub(r"\\(.)", r"\1", piece).encode("utf-8").decode("latin-1"))
    return "".join(out)


def _sizes(value: str) -> tuple[int, int]:
    value = value.strip()
    if "<>" in value:
        low, high = value.split("<>")
        return int(low) + 1, int(high) - 1
    if value.startswith(">"):
        return int(value[1:]) + 1, _MAX_VALUE
    if value.startswith("<"):
        return 0, int(value[1:]) - 1
    return int(value), int(value)


def _expression(value: str) -> Step:
    value = value.strip()
    negated = value.startswith("!")
    body, _, letters = value.lstrip("!").strip('"')[1:].rpartition("/")
    flags = 0
    for letter in letters:
        if letter != "R":
            flags |= _PCRE_FLAGS[letter]  # an unknown flag is a KeyError: the rule is not run
    return Step(expression=regex.compile(body.replace(r"\;", ";"), flags), negated=negated, relative="R" in letters)


def _parse(options: list[tuple[str, str]]) -> Rule:
    info: dict[str, str] = {}
    parts: list[Part] = []
    chosen: tuple[str, str] | None = None
    last: Step | None = None
    for name, value in options:
        if name in ("msg", "sid", "classtype", "metadata"):
            info[name] = value
        if name in BUFFERS:
            parts.append(Part(BUFFERS[name]))
            last = None
        elif name == "threshold" and re.search(r"type\s+limit\b", value):
            continue  # one alert per rule and host is reported anyway
        elif name in _DESCRIPTIVE:
            if name == "fast_pattern" and last and not last.negated:
                chosen = (parts[-1].buffer, last.text.lower())
        elif not parts:
            raise Unsupported(name)  # matches raw packet bytes
        elif name == "content":
            negated = value.strip().startswith("!")
            last = Step(text=_bytes(value.strip().lstrip("!")), negated=negated)
            parts[-1].steps.append(last)
        elif name == "pcre":
            parts[-1].steps.append(_expression(value))
            last = None
        elif name == "dotprefix":
            parts[-1].dotprefix = True
        elif name == "bsize":
            parts[-1].size = _sizes(value)
        elif name == "isdataat" and last and value.replace(" ", "") in ("!1,relative", "1,relative"):
            last.followed = not value.strip().startswith("!")
        elif name == "nocase" and last:
            last.nocase, last.text = True, last.text.lower()
        elif name in ("startswith", "endswith") and last:
            setattr(last, name, True)
        elif name in ("offset", "depth", "distance", "within") and last:
            setattr(last, name, int(value))
        else:
            raise Unsupported(name)
    texts = [(part.buffer, s.text.lower()) for part in parts for s in part.steps if s.text and not s.negated]
    if not texts:
        raise Unsupported("no text to look up")  # shortcut: a pattern-only rule would run on every name
    metadata = re.search(r"signature_severity\s+(\w+)", info.get("metadata", ""))
    technique = re.search(r"mitre_technique_id\s+([A-Za-z0-9.]+)", info.get("metadata", ""))
    return Rule(sid=int(info["sid"]), msg=info.get("msg", "").strip('"'), classtype=info.get("classtype", ""),
                severity=_SEVERITY.get(metadata.group(1).lower() if metadata else "", "low"), parts=parts,
                anchor=chosen or max(texts, key=lambda t: len(t[1])), technique=technique_of(technique.group(1) if technique else None))


def parse_rules(text: str) -> tuple[list[Rule], int]:
    """The rules that can be run, and how many active alert rules cannot."""
    rules, not_run = [], 0
    for line in text.splitlines():
        head = _HEAD.match(line)
        if not head:
            continue  # comments, switched-off rules and other actions
        try:
            if not any(buffer in line for buffer in BUFFERS):
                raise Unsupported("no name buffer")  # most of the file; skip the parsing
            body = head.group(1)
            if len(line) > _MAX_LINE or _OPTION.sub("", body).strip():
                raise Unsupported("text between the options")  # a missing ";" would silently drop a condition
            rules.append(_parse(_OPTION.findall(body)))
        except Exception:  # one odd line, whatever it breaks, must not take the other rules with it
            not_run += 1
    return rules, not_run


def _places(step: Step, value: str, folded: str, end: int) -> Iterator[int]:
    """Every position just past a place this step can match, given where the previous match ended."""
    if step.expression is not None:
        start = end if step.relative else 0  # a relative pattern's ^ means "right after the previous match"
        found = step.expression.search(value[start:], timeout=_PCRE_SECONDS)
        if found:
            yield start + found.end()
        return
    haystack = folded if step.nocase else value
    low = step.offset
    high = len(haystack) if step.depth is None else step.offset + step.depth
    if step.distance is not None or step.within is not None:  # either one makes the match relative
        low = max(low, end + (step.distance or 0))
    if step.within is not None:
        high = min(high, end + (step.distance or 0) + step.within)
    at = haystack.find(step.text, max(low, 0), high)
    while at >= 0:
        stop = at + len(step.text)
        if not ((step.startswith and at) or (step.endswith and stop != len(haystack))
                or (step.followed is not None and step.followed != (stop < len(haystack)))):
            yield stop
        at = haystack.find(step.text, at + 1, high)


def _steps_match(steps: list[Step], value: str, folded: str, end: int, tries: list[int]) -> bool:
    if not steps:
        return True
    step, rest = steps[0], steps[1:]
    places = _places(step, value, folded, end)
    if step.negated:
        return next(places, None) is None and _steps_match(rest, value, folded, end, tries)
    for stop in places:
        tries[0] -= 1
        if tries[0] < 0:
            return False
        if _steps_match(rest, value, folded, stop, tries):
            return True
    return False


def _matches(rule: Rule, values: dict[str, str]) -> bool:
    for part in rule.parts:
        value = values.get(part.buffer)
        if value is None:
            return False
        if part.dotprefix:
            value = "." + value
        if part.size and not part.size[0] <= len(value) <= part.size[1]:
            return False
        try:
            if not _steps_match(part.steps, value, value.lower(), 0, [_MAX_TRIES]):
                return False
        except TimeoutError:
            return False
    return True


class RuleSet:
    def __init__(self, rules: list[Rule], not_run: int = 0) -> None:
        self.size, self.not_run = len(rules), not_run
        self._index: dict[str, dict[str, list[Rule]]] = {}
        for rule in rules:
            buffer, text = rule.anchor
            self._index.setdefault(buffer, {}).setdefault(text, []).append(rule)
        self._lengths = {buffer: sorted({len(text) for text in texts}) for buffer, texts in self._index.items()}

    def match(self, event: dict[str, str]) -> list[Rule]:
        """Rules matched by one thing seen: a looked-up name, a server name, or a certificate (buffer -> text)."""
        values = {k: v[:_MAX_VALUE].encode("utf-8", "replace").decode("latin-1") for k, v in event.items() if v}
        candidates: dict[int, Rule] = {}
        for buffer, value in values.items():
            texts = self._index.get(buffer)
            if not texts:
                continue
            folded = "." + value.lower()  # the dot lets a dotprefix rule's text be found
            for length in self._lengths[buffer]:
                for start in range(len(folded) - length + 1):
                    for rule in texts.get(folded[start:start + length], ()):
                        candidates[id(rule)] = rule
        return [rule for rule in candidates.values() if _matches(rule, values)]
