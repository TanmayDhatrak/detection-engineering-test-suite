from pathlib import Path

import pytest

from detlab.events import SignIn
from detlab.rule import load_rule

ROOT = Path(__file__).parent.parent
PUNE = ("IN", 18.52, 73.86)
NEW_YORK = ("US", 40.71, -74.01)
DAY = 86400


@pytest.fixture(scope="session")
def v3():
    return load_rule(ROOT / "rules" / "v3_context_aware.yml")


@pytest.fixture
def signin():
    """Builds events with sensible defaults, so each test states only what matters."""
    count = 0

    def make(time, outcome="success", user="ana", ip="home", city=PUNE, device="laptop"):
        nonlocal count
        count += 1
        return SignIn(f"t{count}", time, user, ip, outcome, *city, device)

    return make
