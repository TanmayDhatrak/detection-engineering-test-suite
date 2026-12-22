import json

import pytest
from conftest import ROOT

from detlab.evaluate import Rate, compact, evaluate, evaluate_split
from detlab.rule import parse_rule
from detlab.scenarios import make_trials
from detlab.study import tuned_settings
from detlab.tune import apply_settings, choose, read_settings, search


@pytest.fixture(scope="module")
def trials():
    return make_trials("unit", 6)


def constant_rule(threshold):
    signals = [{"id": "s", "weight": 1, "when": {"user_failures": {"gte": threshold}}}]
    return parse_rule(
        {"id": "r", "title": "t", "severity": "low", "alert_at": 1, "signals": signals}
    )


def test_a_rule_that_always_fires_and_one_that_never_does(trials):
    always, never = evaluate(constant_rule(0), trials), evaluate(constant_rule(10**6), trials)
    assert (always.false_alarms.value, never.false_alarms.value) == (1, 0)
    assert never.missed.value == 1


def test_an_alert_on_an_innocent_event_does_not_count_as_catching_the_attack(trials):
    trial = next(t for t in trials if t.scenario.is_attack)
    unlabelled = type(trial)(trial.scenario, trial.name, trial.events, frozenset({"e00001"}))
    assert evaluate(constant_rule(10**6), [unlabelled]).missed.value == 1
    late_only = constant_rule(3)
    assert evaluate(late_only, [unlabelled]).missed.value == 1


def test_wilson_interval_matches_a_published_value():
    low, high = Rate(10, 100).interval
    assert (round(low, 4), round(high, 4)) == (0.0552, 0.1744)


def test_parallel_and_serial_runs_agree(v3):
    parallel = evaluate_split({"v3": v3}, "unit", 6)["v3"]
    assert parallel == evaluate(v3, make_trials("unit", 6))


def test_the_fast_search_agrees_with_really_running_the_rule(v3, trials):
    """The tuner takes shortcuts. Check them against the real engine on scattered candidates."""
    candidates = search(v3, compact(trials, v3))
    for candidate in candidates[:: len(candidates) // 12]:
        report = evaluate(apply_settings(v3, candidate.settings), trials)
        assert report.missed.value == pytest.approx(candidate.missed)
        assert report.false_alarms.value == pytest.approx(candidate.false_alarms)


def test_a_bigger_budget_never_misses_more(v3, trials):
    candidates = search(v3, compact(trials, v3))
    missed = [choose(candidates, b).missed for b in (0, 0.05, 0.1, 0.5, 1)]
    assert missed == sorted(missed, reverse=True)


def test_rule_file_holds_exactly_what_the_tuner_picks(v3):
    assert read_settings(v3) == tuned_settings(v3)


def test_regression_gate(v3):
    report = evaluate_split({"v3": v3}, "gate", 100)["v3"]
    assert report.missed.value <= 0.12
    assert report.false_alarms.value <= 0.10


@pytest.mark.parametrize(
    "signal", ["password_spray", "password_guessing", "mfa_fatigue", "new_device", "new_ip",
               "new_country", "impossible_travel", "trusted_device"],
)  # fmt: skip
def test_removing_any_signal_makes_the_rule_worse(signal):
    """Read from the published study, which CI regenerates and compares."""
    study = json.loads((ROOT / "docs" / "results.json").read_text(encoding="utf-8"))
    base, cut = study["rules"]["v3"], study["ablation"][signal]
    metric = "false_alarms" if signal == "trusted_device" else "missed"
    assert cut[metric]["low"] > base[metric]["high"]
