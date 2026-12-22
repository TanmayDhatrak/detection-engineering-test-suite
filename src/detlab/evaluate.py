"""Scores a rule against labelled trials."""

from __future__ import annotations

import math
import os
from collections.abc import Iterable, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from functools import partial
from statistics import median

from detlab.events import SUCCESS
from detlab.features import FeatureExtractor
from detlab.rule import Rule, describe
from detlab.scenarios import SCENARIOS, Trial, make_trial


@dataclass(frozen=True)
class Rate:
    """A proportion with its 95% Wilson confidence interval."""

    hits: int
    total: int

    @property
    def value(self) -> float:
        return self.hits / self.total if self.total else 0.0

    @property
    def interval(self) -> tuple[float, float]:
        if not self.total:
            return (0.0, 1.0)
        z, n, p = 1.96, self.total, self.value
        centre = p + z * z / (2 * n)
        spread = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
        scale = 1 + z * z / n
        return (max(0.0, (centre - spread) / scale), min(1.0, (centre + spread) / scale))

    def __add__(self, other: Rate) -> Rate:
        return Rate(self.hits + other.hits, self.total + other.total)

    def __str__(self) -> str:
        return f"{self.value:.1%}"


@dataclass(frozen=True)
class Report:
    errors: dict[str, Rate]  # per scenario: missed attacks, or false alarms
    minutes_to_detect: float | None
    caught_before_success: Rate  # among attacks that ended in a successful sign-in

    def _total(self, attack: bool) -> Rate:
        rates = (r for s, r in self.errors.items() if SCENARIOS[s].is_attack == attack)
        return sum(rates, Rate(0, 0))

    @property
    def missed(self) -> Rate:
        return self._total(attack=True)

    @property
    def false_alarms(self) -> Rate:
        return self._total(attack=False)


def evaluate(rule: Rule, trials: Iterable[Trial]) -> Report:
    """Score one rule. See `_judge_trial` for what counts as a catch."""
    return _combine(_judge_trial([rule], trial)[0] for trial in trials)


@dataclass(frozen=True)
class _Verdict:
    scenario: str
    wrong: bool
    minutes: float | None = None
    before_success: bool | None = None


def _judge_trial(rules: Sequence[Rule], trial: Trial) -> list[_Verdict]:
    """An attack counts as caught only if an alert lands on one of the attacker's own events.

    Any alert at all in an innocent trial, including on background traffic, is a false alarm.
    """
    described = {w: describe(trial.events, w) for w in {r.windows for r in rules}}
    verdicts = []
    for rule in rules:
        alerts = rule.judge(described[rule.windows])
        if not trial.scenario.is_attack:
            verdicts.append(_Verdict(trial.scenario.id, bool(alerts)))
            continue
        hits = [a.event.time for a in alerts if a.event.id in trial.malicious]
        attack = [e for e in trial.events if e.id in trial.malicious]
        minutes = (hits[0] - attack[0].time) / 60 if hits else None
        early = None
        if attack[-1].outcome == SUCCESS:
            early = bool(hits) and hits[0] < attack[-1].time
        verdicts.append(_Verdict(trial.scenario.id, not hits, minutes, early))
    return verdicts


def _combine(verdicts: Iterable[_Verdict]) -> Report:
    errors: dict[str, Rate] = {}
    delays = []
    before = Rate(0, 0)
    for v in verdicts:
        errors[v.scenario] = errors.get(v.scenario, Rate(0, 0)) + Rate(int(v.wrong), 1)
        if v.minutes is not None:
            delays.append(v.minutes)
        if v.before_success is not None:
            before += Rate(int(v.before_success), 1)
    return Report(errors, median(delays) if delays else None, before)


# --- Many rules over many trials, spread across processes -------------------------------------

CHUNK = 20


def _workers() -> int:
    return max(1, (os.cpu_count() or 2) // 2)


def _chunks(split: str, per_scenario: int) -> list[tuple[str, str, range]]:
    return [
        (split, scenario, range(first, min(first + CHUNK, per_scenario)))
        for scenario in SCENARIOS
        for first in range(0, per_scenario, CHUNK)
    ]


def _judge_chunk(rules: list[Rule], chunk: tuple[str, str, range]) -> list[list[_Verdict]]:
    split, scenario, numbers = chunk
    return [_judge_trial(rules, make_trial(scenario, split, n)) for n in numbers]


def evaluate_split(rules: dict[str, Rule], split: str, per_scenario: int) -> dict[str, Report]:
    """Score several rules on the same trials. Results do not depend on the worker count."""
    with ProcessPoolExecutor(_workers()) as pool:
        job = partial(_judge_chunk, list(rules.values()))
        rows = [row for part in pool.map(job, _chunks(split, per_scenario)) for row in part]
    return {name: _combine(row[i] for row in rows) for i, name in enumerate(rules)}


def compact_split(rule: Rule, split: str, per_scenario: int) -> list[CompactTrial]:
    with ProcessPoolExecutor(_workers()) as pool:
        parts = pool.map(partial(_compact_chunk, rule), _chunks(split, per_scenario))
        return [trial for part in parts for trial in part]


def _compact_chunk(rule: Rule, chunk: tuple[str, str, range]) -> list[CompactTrial]:
    split, scenario, numbers = chunk
    return compact((make_trial(scenario, split, n) for n in numbers), rule)


@dataclass(frozen=True)
class CompactTrial:
    """The distinct feature rows that decide one trial, with timing and identity removed."""

    is_attack: bool
    rows: tuple[tuple[tuple[str, float], ...], ...]


def compact(trials: Iterable[Trial], rule: Rule) -> list[CompactTrial]:
    """Extract features once so that thousands of candidate rules can be scored quickly."""
    result = []
    for trial in trials:
        extractor = FeatureExtractor(rule.windows)
        rows = set()
        for event in trial.events:
            features = extractor.process(event)
            if not trial.scenario.is_attack or event.id in trial.malicious:
                rows.add(tuple(features.items()))
        result.append(CompactTrial(trial.scenario.is_attack, tuple(rows)))
    return result


def _caught_at(rule: Rule, trials: int, job: tuple[str, int]) -> Rate:
    scenario, level = job
    missed = evaluate(
        rule, (make_trial(scenario, "limits", n, level) for n in range(trials))
    ).missed
    return Rate(missed.total - missed.hits, missed.total)


def detection_limits(
    rule: Rule, levels: dict[str, Sequence[int]], trials: int
) -> dict[str, dict[int, Rate]]:
    """How often each attack is caught as it gets louder. Shows where the rule goes blind."""
    jobs = [(scenario, level) for scenario, steps in levels.items() for level in steps]
    with ProcessPoolExecutor(_workers()) as pool:
        rates = list(pool.map(partial(_caught_at, rule, trials), jobs))
    result: dict[str, dict[int, Rate]] = {scenario: {} for scenario in levels}
    for (scenario, level), rate in zip(jobs, rates, strict=True):
        result[scenario][level] = rate
    return result
