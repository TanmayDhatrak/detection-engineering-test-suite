import dataclasses

import pytest

from detlab.events import SignIn
from detlab.scenarios import SCENARIOS, make_trial


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_trials_are_well_formed(scenario):
    for number in range(5):
        trial = make_trial(scenario, "unit", number)
        ids = [e.id for e in trial.events]
        assert len(ids) == len(set(ids))
        assert trial.malicious <= set(ids)
        assert bool(trial.malicious) == trial.scenario.is_attack
        assert [e.time for e in trial.events] == sorted(e.time for e in trial.events)


def test_same_seed_same_trial_and_splits_differ():
    a, b = make_trial("mfa_fatigue", "tune", 3), make_trial("mfa_fatigue", "tune", 3)
    assert a.events == b.events and a.malicious == b.malicious
    assert a.events != make_trial("mfa_fatigue", "holdout", 3).events


def test_each_attack_is_paired_with_an_innocent_lookalike():
    attacks = [s for s in SCENARIOS.values() if s.is_attack]
    assert len(SCENARIOS) == 6 and len(attacks) == 3
    for attack in attacks:
        twin = SCENARIOS[attack.lookalike]
        assert not twin.is_attack and twin.lookalike == attack.id


def test_the_rule_cannot_see_the_answer():
    names = {f.name for f in dataclasses.fields(SignIn)}
    assert names == {"id", "time", "user", "ip", "outcome", "country", "lat", "lon", "device"}


def test_innocent_people_do_not_sign_in_from_two_places_at_once():
    """A traveller must not keep signing in from home. An early version got this wrong."""
    for number in range(20):
        events = make_trial("business_traveller", "unit", number).events
        abroad = [e for e in events if e.ip == "198.51.100.200"]
        others = [
            e for e in events if e.user == abroad[0].user and e.time > abroad[0].time and e.device
        ]
        assert all(e.ip == "198.51.100.200" for e in others)
