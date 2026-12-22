"""Grid search for the rule's numbers, on tuning data only.

The policy is an alert budget: among settings that raise a false alarm in at most `budget` of
innocent trials, take the one that misses the fewest attacks.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from itertools import product

from detlab.evaluate import CompactTrial
from detlab.rule import Rule

GRID = {
    "spray_users": (3, 4, 5, 6, 8, 12),  # two people mistyping behind one address is not a spray
    "spray_ratio": (0.5, 0.7, 0.9),
    "guesses": (3, 4, 5, 6, 8, 10, 12, 16),
    "mfa_prompts": (2, 3, 4, 5),
    "attack_weight": (2, 3, 4),
}
DEFAULT_BUDGET = 0.05
TUNED_SIGNALS = {"password_spray", "password_guessing", "mfa_fatigue"}


@dataclass(frozen=True)
class Candidate:
    settings: dict[str, float]
    missed: float
    false_alarms: float


def apply_settings(rule: Rule, settings: dict[str, float]) -> Rule:
    conditions = {
        "password_spray": (
            ("ip_failed_users", "gte", settings["spray_users"]),
            ("ip_failure_ratio", "gte", settings["spray_ratio"]),
        ),
        "password_guessing": (("user_failures", "gte", settings["guesses"]),),
        "mfa_fatigue": (("mfa_denials", "gte", settings["mfa_prompts"]),),
    }
    signals = tuple(
        replace(s, when=conditions[s.id], weight=settings["attack_weight"])
        if s.id in conditions
        else s
        for s in rule.signals
    )
    return replace(rule, signals=signals, alert_at=settings["alert_at"])


def read_settings(rule: Rule) -> dict[str, float]:
    """The tuned numbers currently written in a rule file."""
    signals = {s.id: s for s in rule.signals}
    spray = {name: value for name, _, value in signals["password_spray"].when}
    return {
        "spray_users": spray["ip_failed_users"],
        "spray_ratio": spray["ip_failure_ratio"],
        "guesses": signals["password_guessing"].when[0][2],
        "mfa_prompts": signals["mfa_fatigue"].when[0][2],
        "attack_weight": signals["password_spray"].weight,
        "alert_at": rule.alert_at,
    }


def _summarise(rule: Rule, trials: list[CompactTrial]) -> dict[tuple, set[int]]:
    """Group feature rows that no setting in the grid could ever tell apart.

    Each group is (context score, spray outcomes, guesses reached, prompts reached), mapped to
    the trials it appears in. This turns thousands of rows into a few hundred.
    """
    context = replace(rule, signals=tuple(s for s in rule.signals if s.id not in TUNED_SIGNALS))
    groups: dict[tuple, set[int]] = defaultdict(set)
    for number, trial in enumerate(trials):
        for row in trial.rows:
            f = dict(row)
            spray = tuple(
                f["ip_failed_users"] >= users and f["ip_failure_ratio"] >= ratio
                for users, ratio in product(GRID["spray_users"], GRID["spray_ratio"])
            )
            guesses = sum(f["user_failures"] >= v for v in GRID["guesses"])
            prompts = sum(f["mfa_denials"] >= v for v in GRID["mfa_prompts"])
            groups[(context.score(f), spray, guesses, prompts)].add(number)
    return groups


def search(rule: Rule, trials: list[CompactTrial]) -> list[Candidate]:
    """Score every combination in the grid."""
    groups = _summarise(rule, trials)
    spray_pairs = list(product(GRID["spray_users"], GRID["spray_ratio"]))
    attacks = sum(t.is_attack for t in trials)
    innocents = len(trials) - attacks

    candidates = []
    for values in product(*GRID.values()):
        settings = dict(zip(GRID, values, strict=True))
        spray_at = spray_pairs.index((settings["spray_users"], settings["spray_ratio"]))
        guesses_at = GRID["guesses"].index(settings["guesses"])
        prompts_at = GRID["mfa_prompts"].index(settings["mfa_prompts"])
        by_score: dict[int, set[int]] = defaultdict(set)
        for (context, spray, guesses, prompts), numbers in groups.items():
            fired = spray[spray_at] + (guesses > guesses_at) + (prompts > prompts_at)
            by_score[context + settings["attack_weight"] * fired] |= numbers
        alerted: set[int] = set()
        for alert_at in range(max(by_score), 0, -1):
            alerted |= by_score.get(alert_at, set())
            caught = sum(trials[n].is_attack for n in alerted)
            candidates.append(
                Candidate(
                    {**settings, "alert_at": alert_at},
                    missed=1 - caught / attacks,
                    false_alarms=(len(alerted) - caught) / innocents,
                )
            )
    return candidates


def choose(candidates: Iterable[Candidate], budget: float = DEFAULT_BUDGET) -> Candidate:
    """Fewest missed attacks within budget.

    Ties go to the quieter rule, then to the lower thresholds, which cost nothing on the
    tuning data and leave room for quieter attacks.
    """
    allowed = [c for c in candidates if c.false_alarms <= budget]
    if not allowed:
        raise ValueError(f"no setting stays within a false alarm budget of {budget:.0%}")
    return min(
        allowed,
        key=lambda c: (c.missed, c.false_alarms, list(c.settings.values())),
    )


def counts_only(rule: Rule) -> Rule:
    """The rule with every context signal removed: the fair opponent for the full rule."""
    return replace(rule, signals=tuple(s for s in rule.signals if s.id in TUNED_SIGNALS))
