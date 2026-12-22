"""The full experiment: tune on one set of trials, then report on trials never used for tuning."""

from __future__ import annotations

from pathlib import Path

from detlab.evaluate import Rate, Report, compact_split, detection_limits, evaluate_split
from detlab.rule import Rule, load_rule
from detlab.scenarios import SCENARIOS
from detlab.tune import DEFAULT_BUDGET, apply_settings, choose, counts_only, read_settings, search

TUNE_TRIALS = 300  # per scenario
FINAL_TRIALS = 500  # per scenario
LIMIT_TRIALS = 100  # per point
BUDGETS = (0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.2)
LEVELS = {
    "password_spray": (1, 2, 3, 4, 5, 6, 8, 10),
    "password_guessing": (2, 4, 6, 8, 10, 12, 16, 20),
    "mfa_fatigue": (1, 2, 3, 4, 5, 6, 8),
}
RULE_FILES = {
    "v1": "v1_static_threshold.yml",
    "v2": "v2_sensitive.yml",
    "v3": "v3_context_aware.yml",
}


def tuned_settings(rule: Rule, budget: float = DEFAULT_BUDGET) -> dict[str, float]:
    return choose(search(rule, compact_split(rule, "tune", TUNE_TRIALS)), budget).settings


def _rate(rate: Rate) -> dict:
    low, high = rate.interval
    return {
        "hits": rate.hits,
        "total": rate.total,
        "rate": round(rate.value, 4),
        "low": round(low, 4),
        "high": round(high, 4),
    }


def _report(report: Report) -> dict:
    minutes = report.minutes_to_detect
    return {
        "missed": _rate(report.missed),
        "false_alarms": _rate(report.false_alarms),
        "scenarios": {s: _rate(report.errors[s]) for s in SCENARIOS},
        "minutes_to_detect": None if minutes is None else round(minutes, 1),
        "caught_before_success": _rate(report.caught_before_success),
    }


def run_study(rules_dir: Path) -> dict:
    rules = {name: load_rule(rules_dir / file) for name, file in RULE_FILES.items()}
    v3 = rules["v3"]
    plain = counts_only(v3)

    trials = compact_split(v3, "tune", TUNE_TRIALS)
    with_context, without = search(v3, trials), search(plain, trials)

    contenders = dict(rules)
    frontier = []
    for budget in BUDGETS:
        row = {"budget": budget}
        for kind, base, found in (("context", v3, with_context), ("counts", plain, without)):
            settings = choose(found, budget).settings
            contenders[f"{kind}@{budget}"] = apply_settings(base, settings)
            row[f"{kind}_settings"] = settings
        frontier.append(row)
    for signal in v3.signals:
        contenders[f"without:{signal.id}"] = v3.without(signal.id)

    reports = evaluate_split(contenders, "holdout", FINAL_TRIALS)
    for row in frontier:
        for kind in ("context", "counts"):
            row[kind] = _report(reports[f"{kind}@{row['budget']}"])
    limits = detection_limits(v3, LEVELS, LIMIT_TRIALS)
    return {
        "trials": {"tune": TUNE_TRIALS, "final": FINAL_TRIALS, "limits": LIMIT_TRIALS},
        "budget": DEFAULT_BUDGET,
        "settings": read_settings(v3),
        "rules": {name: {"title": rules[name].title, **_report(reports[name])} for name in rules},
        "frontier": frontier,
        "ablation": {s.id: _report(reports[f"without:{s.id}"]) for s in v3.signals},
        "limits": {
            s: [{"level": level, **_rate(rate)} for level, rate in points.items()]
            for s, points in limits.items()
        },
    }
