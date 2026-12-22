import pytest
from conftest import DAY, NEW_YORK

from detlab.features import FEATURES, FeatureExtractor, Windows, distance_km


def last(events, **windows):
    extractor = FeatureExtractor(Windows(**windows))
    for event in events:
        features = extractor.process(event)
    return features


def test_every_documented_feature_is_produced(signin):
    assert set(last([signin(0)])) == set(FEATURES)


def test_known_distance():
    assert distance_km(51.5074, -0.1278, 48.8566, 2.3522) == pytest.approx(344, abs=2)


def test_failures_expire_after_the_window(signin):
    events = [signin(0, "bad_password"), signin(300, "bad_password"), signin(700)]
    assert last(events, user_minutes=10)["user_failures"] == 1


def test_ip_counts_accounts_not_attempts(signin):
    events = [signin(n, "bad_password", user=u, ip="x") for n, u in enumerate("aab")]
    features = last([*events, signin(9, user="c", ip="x")])
    assert features["ip_failed_users"] == 2
    assert features["ip_failure_ratio"] == 0.75


def test_mfa_denials_are_not_password_failures(signin):
    features = last([signin(0, "mfa_denied"), signin(1, "mfa_denied")])
    assert (features["mfa_denials"], features["user_failures"]) == (2, 0)


def test_account_with_no_history_is_not_called_unfamiliar(signin):
    features = last([signin(0)])
    assert not features["new_device"] and not features["new_ip"] and not features["new_country"]


def test_unfamiliar_context_is_noticed_once_history_exists(signin):
    features = last([signin(0), signin(3 * DAY, ip="cafe", city=NEW_YORK, device="")])
    assert features["new_device"] and features["new_ip"] and features["new_country"]


def test_an_intruder_is_not_trusted_straight_away(signin):
    """One successful sign-in must not teach the baseline that the attacker belongs."""
    intruder = {"ip": "evil", "city": NEW_YORK, "device": "kali"}
    events = [signin(0), signin(3 * DAY, **intruder), signin(3 * DAY + 3600, **intruder)]
    assert last(events)["new_device"] == 1


def test_failed_sign_ins_never_build_trust(signin):
    events = [signin(0)]
    events += [signin(n * DAY, "bad_password", ip="evil", device="kali") for n in range(1, 5)]
    assert last(events)["new_ip"] == 1


def test_travel_ignores_short_hops_and_flags_long_ones(signin):
    mumbai = ("IN", 19.08, 72.88)
    assert last([signin(0), signin(60, city=mumbai)])["travel_kmh"] == 0
    assert last([signin(0), signin(3600, city=NEW_YORK)])["travel_kmh"] > 10_000


def test_out_of_order_events_are_refused(signin):
    with pytest.raises(ValueError, match="out of order"):
        last([signin(10), signin(5)])
