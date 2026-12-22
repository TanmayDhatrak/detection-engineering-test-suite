"""Six labelled scenarios: three attacks, each paired with an innocent lookalike.

Every trial is a week of ordinary sign-ins for a small company, including the stray guesses
that any public sign-in page receives, then one scenario on day eight. Each trial is drawn from
its own seed, so it varies in size, speed and how careful the attacker is, but the same seed
always gives the same trial. All data is synthetic, and all addresses and domains come from
ranges reserved for documentation.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass

from detlab.events import BAD_PASSWORD, MFA_DENIED, SUCCESS, SignIn

START = 1_767_571_200  # Monday 5 January 2026, 00:00 UTC
MINUTE, HOUR, DAY = 60, 3600, 86400
SCENARIO_DAY = START + 7 * DAY
USERS = 30

OFFICE = ("IN", 18.52, 73.86)
OFFICE_IP = "192.0.2.10"
HOME_CITIES = [OFFICE, ("IN", 18.63, 73.80), ("IN", 19.08, 72.88)]  # all within a commute
OTHER_DOMESTIC_CITIES = [("IN", 28.61, 77.21), ("IN", 12.97, 77.59), ("IN", 22.57, 88.36)]
FOREIGN_CITIES = [
    ("NL", 52.37, 4.90),
    ("US", 40.71, -74.01),
    ("BR", -23.55, -46.63),
    ("SG", 1.35, 103.82),
    ("DE", 50.11, 8.68),
    ("AE", 25.20, 55.27),
]


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    is_attack: bool
    mitre: str
    lookalike: str
    summary: str
    build: Callable[[World, int | None], None]


@dataclass(frozen=True)
class Trial:
    scenario: Scenario
    name: str
    events: list[SignIn]
    malicious: frozenset[str]


@dataclass
class _Person:
    email: str
    city: tuple[str, float, float]
    home_ip: str
    laptop: str


class World:
    """A small company, and the sign-ins it produces."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.events: list[SignIn] = []
        self.malicious: set[str] = set()
        self._count = 0
        self.people = [
            _Person(
                email=f"user{n:02d}@example.com",
                city=rng.choice(HOME_CITIES),
                home_ip=f"2001:db8:1:{n:x}::1",
                laptop=f"laptop-{n:02d}",
            )
            for n in range(USERS)
        ]

    def add(
        self,
        time: float,
        person: _Person,
        ip: str,
        city: tuple[str, float, float],
        outcome: str,
        device: str = "",
        malicious: bool = False,
    ) -> None:
        self._count += 1
        event_id = f"e{self._count:05d}"
        self.events.append(SignIn(event_id, time, person.email, ip, outcome, *city, device))
        if malicious:
            self.malicious.add(event_id)

    def silence(self, person: _Person, days: int) -> None:
        """Remove someone's ordinary sign-ins for the last `days`, because they were away."""
        since = SCENARIO_DAY - (days - 1) * DAY
        self.events = [
            e for e in self.events if e.user != person.email or not e.device or e.time < since
        ]

    def ordinary_week(self) -> None:
        for person in self.people:
            for day in range(8):
                for _ in range(self.rng.randint(1, 3)):
                    time = START + day * DAY + self.rng.uniform(2, 14) * HOUR
                    office = day % 7 < 5 and self.rng.random() < 0.6
                    ip, city = (OFFICE_IP, OFFICE) if office else (person.home_ip, person.city)
                    if self.rng.random() < 0.05:
                        typo_time = time - self.rng.uniform(5, 40)
                        self.add(typo_time, person, ip, city, BAD_PASSWORD, person.laptop)
                    self.add(time, person, ip, city, SUCCESS, person.laptop)
        self.internet_noise()

    def internet_noise(self) -> None:
        """Stray single guesses from around the world, which every public sign-in page gets.

        Nobody can act on these one at a time, so alerting on them counts as a false alarm.
        """
        for _ in range(self.rng.randint(5, 25)):
            ip = f"2001:db8:bad:{self.rng.randrange(65536):x}::1"
            time = START + self.rng.uniform(0, 8) * DAY
            person, city = self.rng.choice(self.people), self.rng.choice(FOREIGN_CITIES)
            self.add(time, person, ip, city, BAD_PASSWORD)

    def attacker_city(self) -> tuple[str, float, float]:
        """One attacker in five rents an address in the victim's own country."""
        return self.rng.choice(OTHER_DOMESTIC_CITIES if self.rng.random() < 0.2 else FOREIGN_CITIES)

    def attacker_ips(self, most: int) -> list[str]:
        block = self.rng.randint(1, 200)
        return [f"203.0.113.{block + n}" for n in range(self.rng.randint(1, most))]

    def start_time(self) -> float:
        return SCENARIO_DAY + self.rng.uniform(2, 12) * HOUR


def _password_spray(world: World, intensity: int | None) -> None:
    rng = world.rng
    targets = rng.sample(world.people, intensity or rng.randint(4, 28))
    ips = world.attacker_ips(1 if intensity else 4)
    city, time, gap = world.attacker_city(), world.start_time(), rng.uniform(5, 240)
    for n, person in enumerate(targets):
        time += gap * rng.uniform(0.5, 1.5)
        world.add(time, person, ips[n % len(ips)], city, BAD_PASSWORD, malicious=True)
    if rng.random() < 0.5:
        time += gap * rng.uniform(0.5, 1.5)
        world.add(time, rng.choice(targets), ips[0], city, SUCCESS, malicious=True)


def _password_guessing(world: World, intensity: int | None) -> None:
    rng = world.rng
    victim = rng.choice(world.people)
    ips, city, time = world.attacker_ips(6), world.attacker_city(), world.start_time()
    attempts = intensity or rng.randint(4, 40)
    gap = rng.uniform(5, 40) * MINUTE if rng.random() < 0.4 else rng.uniform(2, 60)
    for _ in range(attempts):
        time += gap * rng.uniform(0.5, 1.5)
        world.add(time, victim, rng.choice(ips), city, BAD_PASSWORD, malicious=True)
    if rng.random() < 0.6:
        time += gap * rng.uniform(0.5, 1.5)
        world.add(time, victim, rng.choice(ips), city, SUCCESS, malicious=True)


def _mfa_fatigue(world: World, intensity: int | None) -> None:
    rng = world.rng
    victim = rng.choice(world.people)
    ip, city, time = world.attacker_ips(1)[0], world.attacker_city(), world.start_time()
    for _ in range(intensity or rng.randint(2, 12)):
        time += rng.uniform(0.5, 8) * MINUTE
        world.add(time, victim, ip, city, MFA_DENIED, malicious=True)
    if rng.random() < 0.6:
        time += rng.uniform(0.5, 8) * MINUTE
        world.add(time, victim, ip, city, SUCCESS, malicious=True)


def _office_rush(world: World, intensity: int | None) -> None:
    """The morning after a company-wide password reset: everyone fumbles, from one address."""
    rng = world.rng
    opening = SCENARIO_DAY + 3 * HOUR
    typo_rate = rng.uniform(0.15, 0.6)
    for person in rng.sample(world.people, intensity or rng.randint(15, 28)):
        time = opening + rng.uniform(0, 45) * MINUTE
        device = "" if rng.random() < 0.1 else person.laptop
        while rng.random() < typo_rate:
            world.add(time, person, OFFICE_IP, OFFICE, BAD_PASSWORD, device)
            time += rng.uniform(5, 60)
        world.add(time, person, OFFICE_IP, OFFICE, SUCCESS, device)


def _forgotten_password(world: World, intensity: int | None) -> None:
    """Someone back from holiday. One in four tries from a new phone, half of those on 4G."""
    rng = world.rng
    person, time = rng.choice(world.people), world.start_time()
    world.silence(person, days=3)
    new_phone = rng.random() < 0.25
    on_mobile_data = new_phone and rng.random() < 0.5
    ip = "198.51.100.77" if on_mobile_data else person.home_ip
    device = "" if new_phone else person.laptop
    for _ in range(intensity or rng.randint(2, 12)):
        time += rng.uniform(5, 180)
        world.add(time, person, ip, person.city, BAD_PASSWORD, device)
    time += rng.uniform(1, 15) * MINUTE
    world.add(time, person, ip, person.city, SUCCESS, device)


def _business_traveller(world: World, intensity: int | None) -> None:
    """Abroad on hotel wifi with poor signal, sometimes with a new phone, sometimes on a VPN."""
    rng = world.rng
    person, time = rng.choice(world.people), world.start_time()
    world.silence(person, days=2)
    city = rng.choice(FOREIGN_CITIES)
    device = "" if rng.random() < 0.2 else person.laptop
    if rng.random() < 0.4:  # the VPN at home, minutes before the hotel network
        vpn_time = time - rng.uniform(5, 60) * MINUTE
        world.add(vpn_time, person, OFFICE_IP, OFFICE, SUCCESS, person.laptop)
    for _ in range(rng.randint(0, 4) if intensity is None else intensity):
        time += rng.uniform(0.5, 3) * MINUTE
        world.add(time, person, "198.51.100.200", city, MFA_DENIED, device)
    time += rng.uniform(0.5, 3) * MINUTE
    world.add(time, person, "198.51.100.200", city, SUCCESS, device)


SCENARIOS = {
    s.id: s
    for s in [
        Scenario(
            "password_spray",
            "Password spray",
            True,
            "T1110.003",
            "office_rush",
            "A few guesses against many accounts, from one to four addresses.",
            _password_spray,
        ),
        Scenario(
            "office_rush",
            "Office password reset",
            False,
            "",
            "password_spray",
            "Many staff mistype a new password behind one shared office address.",
            _office_rush,
        ),
        Scenario(
            "password_guessing",
            "Password guessing",
            True,
            "T1110.001",
            "forgotten_password",
            "4 to 40 guesses at one account, fast or slow, from up to six addresses.",
            _password_guessing,
        ),
        Scenario(
            "forgotten_password",
            "Forgotten password",
            False,
            "",
            "password_guessing",
            "One person fails up to 12 times, sometimes from a brand-new phone.",
            _forgotten_password,
        ),
        Scenario(
            "mfa_fatigue",
            "MFA fatigue",
            True,
            "T1621",
            "business_traveller",
            "A stolen password, then repeated prompts until the user gives in.",
            _mfa_fatigue,
        ),
        Scenario(
            "business_traveller",
            "Business traveller",
            False,
            "",
            "mfa_fatigue",
            "A new country, missed prompts, and a VPN that looks like impossible travel.",
            _business_traveller,
        ),
    ]
}


def make_trial(scenario_id: str, split: str, number: int, intensity: int | None = None) -> Trial:
    """Build one reproducible trial. `split` keeps tuning data and final test data apart."""
    scenario = SCENARIOS[scenario_id]
    name = f"{split}/{scenario_id}/{number}"
    world = World(random.Random(name))
    world.ordinary_week()
    scenario.build(world, intensity)
    events = sorted(world.events, key=lambda e: e.time)
    return Trial(scenario, name, events, frozenset(world.malicious))


def make_trials(split: str, per_scenario: int) -> list[Trial]:
    return [make_trial(s, split, n) for s in SCENARIOS for n in range(per_scenario)]
