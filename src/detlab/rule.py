"""Detection rules as YAML: load, validate, score and explain."""

from __future__ import annotations

import operator
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, fields, replace
from pathlib import Path

import yaml

from detlab.events import SignIn
from detlab.features import FEATURES, FeatureExtractor, Windows

OPERATORS = {"gte": operator.ge, "lte": operator.le, "eq": operator.eq}
SEVERITIES = {"low", "medium", "high", "critical"}


class RuleError(ValueError):
    """The rule file is not valid."""


@dataclass(frozen=True)
class Signal:
    id: str
    weight: int
    when: tuple[tuple[str, str, float], ...]
    mitre: str = ""
    why: str = ""

    def matches(self, features: dict[str, float]) -> bool:
        return all(OPERATORS[op](features[name], value) for name, op, value in self.when)


@dataclass(frozen=True)
class Alert:
    event: SignIn
    score: int
    reasons: tuple[str, ...]
    entity: str
    features: dict[str, float] = field(compare=False)


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    alert_at: int
    signals: tuple[Signal, ...]
    windows: Windows = Windows()
    suppress_minutes: float = 60
    description: str = ""

    def matched(self, features: dict[str, float]) -> list[Signal]:
        return [s for s in self.signals if s.matches(features)]

    def score(self, features: dict[str, float]) -> int:
        return sum(s.weight for s in self.signals if s.matches(features))

    def without(self, signal_id: str) -> Rule:
        """The same rule with one signal removed, for ablation tests."""
        kept = tuple(s for s in self.signals if s.id != signal_id)
        if len(kept) == len(self.signals):
            raise KeyError(signal_id)
        return replace(self, signals=kept)

    def run(self, events: Iterable[SignIn]) -> list[Alert]:
        """Replay events and return alerts, at most one per entity per suppression window."""
        return self.judge(describe(events, self.windows))

    def judge(self, described: Sequence[tuple[SignIn, dict[str, float]]]) -> list[Alert]:
        """The second half of `run`, for callers that reuse features across several rules."""
        last_alert: dict[str, float] = {}
        alerts = []
        scores: dict[tuple, int] = {}  # ordinary sign-ins look alike, so remember their scores
        for event, features in described:
            key = tuple(features.values())
            score = scores.get(key)
            if score is None:
                score = scores[key] = self.score(features)
            if score < self.alert_at:
                continue
            matched = self.matched(features)
            # A spray is one incident against many accounts, so group it by source IP.
            sprayed = any(name == "ip_failed_users" for s in matched for name, *_ in s.when)
            entity = f"ip:{event.ip}" if sprayed else f"user:{event.user}"
            if event.time - last_alert.get(entity, float("-inf")) < self.suppress_minutes * 60:
                continue
            last_alert[entity] = event.time
            reasons = tuple(f"{s.id} ({s.weight:+d})" for s in matched)
            alerts.append(Alert(event, score, reasons, entity, features))
        return alerts


def describe(events: Iterable[SignIn], windows: Windows) -> list[tuple[SignIn, dict[str, float]]]:
    extractor = FeatureExtractor(windows)
    return [(e, extractor.process(e)) for e in sorted(events, key=lambda e: e.time)]


def parse_rule(data: dict) -> Rule:
    if not isinstance(data, dict):
        raise RuleError("a rule must be a mapping")
    unknown = set(data) - {f.name for f in fields(Rule)}
    if unknown:
        raise RuleError(f"unknown keys: {sorted(unknown)}")
    for key in ("id", "title", "severity", "alert_at", "signals"):
        if key not in data:
            raise RuleError(f"missing key: {key}")
    if data["severity"] not in SEVERITIES:
        raise RuleError(f"severity must be one of {sorted(SEVERITIES)}")
    signals = tuple(_parse_signal(s) for s in data["signals"])
    ids = [s.id for s in signals]
    if len(ids) != len(set(ids)):
        raise RuleError("signal ids must be unique")
    reachable = sum(s.weight for s in signals if s.weight > 0)
    if not 0 < data["alert_at"] <= reachable:
        raise RuleError(f"alert_at must be between 1 and {reachable}, or the rule is meaningless")
    try:
        windows = Windows(**data.get("windows", {}))
    except TypeError as error:
        raise RuleError(f"windows: {error}") from error
    return Rule(**{**data, "signals": signals, "windows": windows})


def _parse_signal(data: dict) -> Signal:
    name = data.get("id", "?")
    if not isinstance(data.get("weight"), int):
        raise RuleError(f"signal {name}: weight must be a whole number")
    when = []
    for feature, test in (data.get("when") or {}).items():
        if feature not in FEATURES:
            raise RuleError(f"signal {name}: unknown feature {feature!r}")
        for op, value in test.items():
            if op not in OPERATORS:
                raise RuleError(f"signal {name}: unknown operator {op!r}")
            when.append((feature, op, value))
    if not when:
        raise RuleError(f"signal {name}: needs at least one condition")
    return Signal(name, data["weight"], tuple(when), data.get("mitre", ""), data.get("why", ""))


def load_rule(path: str | Path) -> Rule:
    return parse_rule(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
