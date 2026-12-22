import copy

import pytest
import yaml
from conftest import DAY, NEW_YORK, ROOT

from detlab.rule import RuleError, load_rule, parse_rule

VALID = {
    "id": "r",
    "title": "t",
    "severity": "low",
    "alert_at": 1,
    "signals": [{"id": "s", "weight": 1, "when": {"user_failures": {"gte": 3}}}],
}


@pytest.mark.parametrize("path", sorted((ROOT / "rules").glob("*.yml")), ids=lambda p: p.stem)
def test_every_shipped_rule_is_valid(path):
    assert load_rule(path).signals


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda r: r.pop("title"), "missing key: title"),
        (lambda r: r.update(severity="scary"), "severity"),
        (lambda r: r.update(alert_at=2), "alert_at"),
        (lambda r: r.update(alert_at=0), "alert_at"),
        (lambda r: r.update(colour="red"), "unknown keys"),
        (lambda r: r.update(windows={"weeks": 1}), "windows"),
        (lambda r: r["signals"][0].update(when={"vibes": {"gte": 1}}), "unknown feature"),
        (lambda r: r["signals"][0].update(when={"user_failures": {"gt": 1}}), "unknown operator"),
        (lambda r: r["signals"][0].update(when={}), "at least one condition"),
        (lambda r: r["signals"].append(r["signals"][0]), "unique"),
    ],
)
def test_broken_rules_are_refused_with_a_clear_reason(change, message):
    rule = copy.deepcopy(VALID)
    change(rule)
    with pytest.raises(RuleError, match=message):
        parse_rule(rule)


def test_threshold_is_inclusive(signin):
    rule = parse_rule(VALID)
    assert not rule.run([signin(n, "bad_password") for n in range(2)])
    assert len(rule.run([signin(n, "bad_password") for n in range(3)])) == 1


def test_repeat_alerts_are_suppressed_then_resume(signin):
    rule = parse_rule({**VALID, "suppress_minutes": 60})
    burst = [signin(n, "bad_password") for n in range(20)]
    later = [signin(2 * 3600 + n, "bad_password") for n in range(3)]
    assert len(rule.run(burst)) == 1
    assert len(rule.run(burst + later)) == 2


def test_a_spray_is_one_incident_grouped_by_address(v3, signin):
    people = [f"user{n}" for n in range(12)]
    history = [signin(n, user=p, ip=p) for n, p in enumerate(people)]
    spray = [
        signin(3 * DAY + n * 30, "bad_password", user=p, ip="evil", city=NEW_YORK, device="")
        for n, p in enumerate(people)
    ]
    alerts = v3.run(history + spray)
    assert [a.entity for a in alerts] == ["ip:evil"]
    assert "password_spray (+2)" in alerts[0].reasons


def test_owner_forgetting_a_password_on_their_laptop_is_not_an_alert(v3, signin):
    fumbles = [signin(3 * DAY + n * 20, "bad_password") for n in range(30)]
    assert v3.run([signin(0), *fumbles, signin(3 * DAY + 900)]) == []


def test_one_stray_guess_from_abroad_is_not_an_alert(v3, signin):
    """Every public sign-in page gets these all day. An early version alerted on each one."""
    stray = signin(3 * DAY + 600, "bad_password", ip="evil", city=NEW_YORK, device="")
    assert v3.run([signin(0), signin(3 * DAY), stray]) == []


def test_input_order_does_not_matter(v3, signin):
    events = [signin(0)] + [
        signin(3 * DAY + n * 20, "bad_password", ip="evil", city=NEW_YORK, device="")
        for n in range(10)
    ]
    assert v3.run(events) == v3.run(events[::-1]) != []


def test_yaml_tags_cannot_run_code(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("!!python/object/apply:os.getcwd []")
    with pytest.raises(yaml.YAMLError):
        load_rule(bad)
