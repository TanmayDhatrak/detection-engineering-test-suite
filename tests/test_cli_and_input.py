import json

import pytest
from conftest import ROOT

from detlab import render
from detlab.cli import main
from detlab.events import from_entra, read_jsonl, write_jsonl

RULE = str(ROOT / "rules" / "v3_context_aware.yml")
ENTRA = {
    "id": "abc",
    "createdDateTime": "2026-01-12T09:30:00Z",
    "userPrincipalName": "Ana@Example.com",
    "ipAddress": "203.0.113.9",
    "status": {"errorCode": 50126},
    "location": {
        "countryOrRegion": "NL",
        "geoCoordinates": {"latitude": 52.37, "longitude": 4.9},
    },
    "deviceDetail": {"deviceId": ""},
}


def test_entra_record_is_converted():
    event = from_entra(ENTRA)
    assert (event.user, event.outcome, event.country) == ("ana@example.com", "bad_password", "NL")
    assert event.iso_time == "2026-01-12 09:30:00Z"


@pytest.mark.parametrize(
    ("code", "outcome"), [(0, "success"), (500121, "mfa_denied"), (7, "other")]
)
def test_entra_codes(code, outcome):
    assert from_entra({**ENTRA, "status": {"errorCode": code}}).outcome == outcome


def test_entra_record_with_missing_details_still_loads():
    event = from_entra({**ENTRA, "location": None, "deviceDetail": None})
    assert (event.country, event.device) == ("", "")


def test_jsonl_round_trip(signin):
    events = [signin(1_768_210_200), signin(1_768_210_260, "bad_password")]
    assert list(read_jsonl(write_jsonl(events).splitlines())) == events


def test_bad_line_is_reported_by_number():
    with pytest.raises(ValueError, match="line 2"):
        list(read_jsonl(["", "{not json"]))


def test_scan_finds_the_attack_in_the_example_log(capsys):
    assert main(["scan", str(ROOT / "examples" / "signins.jsonl"), "--rule", RULE]) == 0
    out = capsys.readouterr().out
    assert "ALERT" in out and "mfa_fatigue" in out


def test_scan_reports_an_unreadable_file(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "none.jsonl"), "--rule", RULE]) == 2
    assert "Cannot read" in capsys.readouterr().err


def test_test_command_fails_the_build_when_over_the_limit():
    args = ["test", "--rule", RULE, "--trials", "10"]
    assert main([*args, "--max-missed", "1", "--max-false-alarms", "1"]) == 0
    assert main([*args, "--max-missed", "-1"]) == 1


def test_published_files_match_the_published_results():
    study = json.loads((ROOT / "docs" / "results.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert render.fill_readme(readme, study) == readme
    for name, draw in {
        "tradeoff.svg": render.tradeoff_svg,
        "limits.svg": render.limits_svg,
        "index.html": render.html,
    }.items():
        assert (ROOT / "docs" / name).read_text(encoding="utf-8") == draw(study), name
