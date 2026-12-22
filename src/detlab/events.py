"""The sign-in event, and readers for JSON Lines and Microsoft Entra ID exports."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

SUCCESS = "success"
BAD_PASSWORD = "bad_password"
MFA_DENIED = "mfa_denied"
OTHER = "other"
OUTCOMES = {SUCCESS, BAD_PASSWORD, MFA_DENIED, OTHER}

# Microsoft Entra ID sign-in error codes that this project cares about.
ENTRA_CODES = {
    0: SUCCESS,
    50126: BAD_PASSWORD,  # invalid username or password
    50053: BAD_PASSWORD,  # account locked, or IP blocked, after repeated failures
    50074: MFA_DENIED,  # strong authentication required and not passed
    500121: MFA_DENIED,  # authentication failed during the MFA request
}


@dataclass(frozen=True, slots=True)
class SignIn:
    """One sign-in attempt. It deliberately has no label: a rule must never see the answer."""

    id: str
    time: float  # Unix seconds, UTC
    user: str
    ip: str
    outcome: str
    country: str
    lat: float
    lon: float
    device: str = ""  # empty when the device is not registered

    def __post_init__(self) -> None:
        if self.outcome not in OUTCOMES:
            raise ValueError(f"unknown outcome {self.outcome!r}")

    @property
    def iso_time(self) -> str:
        return datetime.fromtimestamp(self.time, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _parse_time(value: str | float | int) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def from_entra(record: dict) -> SignIn:
    """Convert one Microsoft Graph `signIn` record."""
    location = record.get("location") or {}
    geo = location.get("geoCoordinates") or {}
    code = int((record.get("status") or {}).get("errorCode", -1))
    return SignIn(
        id=record["id"],
        time=_parse_time(record["createdDateTime"]),
        user=record["userPrincipalName"].lower(),
        ip=record.get("ipAddress") or "",
        outcome=ENTRA_CODES.get(code, OTHER),
        country=location.get("countryOrRegion") or "",
        lat=float(geo.get("latitude") or 0.0),
        lon=float(geo.get("longitude") or 0.0),
        device=(record.get("deviceDetail") or {}).get("deviceId") or "",
    )


def read_jsonl(lines: Iterable[str], source: str = "native") -> Iterator[SignIn]:
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
            if source == "entra":
                yield from_entra(record)
            else:
                record["time"] = _parse_time(record["time"])
                yield SignIn(**record)
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"line {number}: {error}") from error


def write_jsonl(events: Iterable[SignIn]) -> str:
    rows = ({**asdict(e), "time": e.iso_time.replace(" ", "T")} for e in events)
    return "".join(json.dumps(row) + "\n" for row in rows)
