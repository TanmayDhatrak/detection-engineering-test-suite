"""Turns a stream of sign-ins into the facts a rule can reason about.

The extractor only ever looks backwards. Each event is described using what was known at
that moment, exactly as a live detection would see it.
"""

from __future__ import annotations

import math
from collections import defaultdict, deque
from dataclasses import dataclass

from detlab.events import BAD_PASSWORD, MFA_DENIED, SUCCESS, SignIn

FEATURES = {
    "is_success": "1 if this sign-in succeeded",
    "password_accepted": "1 if the password was right, even if MFA then stopped the sign-in",
    "ip_failed_users": "distinct accounts that failed a password from this IP, in the IP window",
    "ip_failure_ratio": "share of sign-ins from this IP that failed a password, in the IP window",
    "user_failures": "password failures on this account, in the user window",
    "mfa_denials": "MFA prompts denied or timed out on this account, in the MFA window",
    "known_device": "1 if this account has a trusted history with this device",
    "new_device": "1 if this account has history, but not with this device",
    "new_ip": "1 if this account has history, but not from this IP",
    "new_country": "1 if this account has history, but not from this country",
    "travel_kmh": "speed needed to get here from this account's last successful sign-in",
}

# Two cities closer than this are treated as the same place: IP geolocation is imprecise.
MIN_TRAVEL_KM = 500


@dataclass(frozen=True)
class Windows:
    ip_minutes: float = 60
    user_minutes: float = 360
    mfa_minutes: float = 60
    trust_after_hours: float = 24


def distance_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance (haversine)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    a = (
        math.sin((p2 - p1) / 2) ** 2
        + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    )
    return 6371 * 2 * math.asin(math.sqrt(min(1.0, a)))


class _Profile:
    """When each device, IP and country first signed this account in successfully."""

    __slots__ = ("devices", "ips", "countries", "last_success")

    def __init__(self) -> None:
        self.devices: dict[str, float] = {}
        self.ips: dict[str, float] = {}
        self.countries: dict[str, float] = {}
        self.last_success: SignIn | None = None


class FeatureExtractor:
    def __init__(self, windows: Windows | None = None) -> None:
        self.windows = windows or Windows()
        self._by_ip: dict[str, deque] = defaultdict(deque)
        self._failures: dict[str, deque] = defaultdict(deque)
        self._denials: dict[str, deque] = defaultdict(deque)
        self._profiles: dict[str, _Profile] = defaultdict(_Profile)
        self._clock = -math.inf

    def process(self, event: SignIn) -> dict[str, float]:
        """Describe one event. Events must arrive in time order."""
        if event.time < self._clock:
            raise ValueError(f"event {event.id} is out of order")
        self._clock = now = event.time
        w = self.windows
        failed = event.outcome == BAD_PASSWORD

        ip_log = self._by_ip[event.ip]
        ip_log.append((now, event.user, failed))
        _expire(ip_log, now - w.ip_minutes * 60)
        failures = self._failures[event.user]
        if failed:
            failures.append((now,))
        _expire(failures, now - w.user_minutes * 60)
        denials = self._denials[event.user]
        if event.outcome == MFA_DENIED:
            denials.append((now,))
        _expire(denials, now - w.mfa_minutes * 60)

        profile = self._profiles[event.user]
        trusted_before = now - w.trust_after_hours * 3600
        has_history = any(first <= trusted_before for first in profile.ips.values())

        def trusted(seen: dict[str, float], key: str) -> bool:
            return bool(key) and seen.get(key, math.inf) <= trusted_before

        known_device = trusted(profile.devices, event.device)
        features = {
            "is_success": int(event.outcome == SUCCESS),
            "password_accepted": int(event.outcome in (SUCCESS, MFA_DENIED)),
            "ip_failed_users": len({user for _, user, bad in ip_log if bad}),
            "ip_failure_ratio": round(sum(bad for *_, bad in ip_log) / len(ip_log), 2),
            "user_failures": len(failures),
            "mfa_denials": len(denials),
            "known_device": int(known_device),
            "new_device": int(has_history and not known_device),
            "new_ip": int(has_history and not trusted(profile.ips, event.ip)),
            "new_country": int(has_history and not trusted(profile.countries, event.country)),
            "travel_kmh": _travel_speed(profile.last_success, event),
        }

        if event.outcome == SUCCESS:
            profile.ips.setdefault(event.ip, now)
            profile.countries.setdefault(event.country, now)
            if event.device:
                profile.devices.setdefault(event.device, now)
            profile.last_success = event
        return features


def _expire(log: deque, cutoff: float) -> None:
    while log and log[0][0] < cutoff:
        log.popleft()


def _travel_speed(previous: SignIn | None, event: SignIn) -> int:
    if previous is None:
        return 0
    km = distance_km(previous.lat, previous.lon, event.lat, event.lon)
    if km < MIN_TRAVEL_KM:
        return 0
    hours = max((event.time - previous.time) / 3600, 1 / 60)
    return round(km / hours)
