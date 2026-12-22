"""Command line: test, tune, demo, scan and report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from detlab import render
from detlab.evaluate import evaluate_split
from detlab.events import read_jsonl
from detlab.rule import Alert, load_rule
from detlab.scenarios import SCENARIOS, make_trial
from detlab.study import run_study, tuned_settings
from detlab.tune import DEFAULT_BUDGET, read_settings

DEFAULT_RULE = "rules/v3_context_aware.yml"


def _print_alert(alert: Alert) -> None:
    e = alert.event
    print(f"  ALERT  {e.iso_time}  score {alert.score}  {alert.entity}")
    print(f"         {e.user} from {e.ip} ({e.country}), outcome: {e.outcome}")
    print(f"         because: {', '.join(alert.reasons)}")


def cmd_test(args) -> int:
    rule = load_rule(args.rule)
    report = evaluate_split({"rule": rule}, "gate", args.trials)["rule"]
    print(f"{rule.id}: {rule.title}\n")
    print(f"  {'scenario':<24}{'kind':<10}{'error rate':>11}   95% interval")
    for scenario in SCENARIOS.values():
        rate = report.errors[scenario.id]
        low, high = rate.interval
        kind = "attack" if scenario.is_attack else "innocent"
        print(f"  {scenario.title:<24}{kind:<10}{rate!s:>11}   {low:.1%} to {high:.1%}")
    failed = False
    print()
    for label, rate, limit in (
        ("attacks missed", report.missed, args.max_missed),
        ("false alarms", report.false_alarms, args.max_false_alarms),
    ):
        ok = rate.value <= limit
        failed |= not ok
        print(f"  {'PASS' if ok else 'FAIL'}  {label}: {rate} (limit {limit:.1%})")
    return int(failed)


def cmd_tune(args) -> int:
    rule = load_rule(args.rule)
    current, best = read_settings(rule), tuned_settings(rule, args.budget)
    print(f"Best settings with false alarms in at most {args.budget:.1%} of innocent trials:\n")
    for name, value in best.items():
        note = "" if current[name] == value else f"   (rule file has {current[name]})"
        print(f"  {name:<14}{value}{note}")
    return 0


def cmd_demo(args) -> int:
    rule = load_rule(args.rule)
    trial = make_trial(args.scenario, "demo", args.number)
    alerts = rule.run(trial.events)
    kind = "attack" if trial.scenario.is_attack else "innocent"
    print(f"{trial.scenario.title} ({kind}): {trial.scenario.summary}")
    print(f"{len(trial.events)} sign-ins replayed, {len(trial.malicious)} of them malicious\n")
    for alert in alerts:
        _print_alert(alert)
    caught = any(a.event.id in trial.malicious for a in alerts)
    if trial.scenario.is_attack:
        print("\nAttack caught." if caught else "\nAttack missed.")
    else:
        print("\nFalse alarm." if alerts else "Correctly stayed quiet.")
    return 0


def cmd_scan(args) -> int:
    rule = load_rule(args.rule)
    try:
        with open(args.file, encoding="utf-8") as lines:
            events = list(read_jsonl(lines, args.source))
    except (OSError, ValueError) as error:
        print(f"Cannot read {args.file}: {error}", file=sys.stderr)
        return 2
    alerts = rule.run(events)
    print(f"{len(events)} sign-ins, {len(alerts)} alerts\n")
    for alert in alerts:
        _print_alert(alert)
    return 0


def cmd_report(args) -> int:
    root = Path(args.root)
    study = run_study(root / "rules")
    results = root / "docs" / "results.json"
    if args.check:
        if json.loads(results.read_text(encoding="utf-8")) == json.loads(json.dumps(study)):
            print("Published results reproduce exactly.")
            return 0
        print("Published results do not match. Run `detlab report` and review the change.")
        return 1
    readme = root / "README.md"
    files = {
        results: json.dumps(study, indent=1) + "\n",
        root / "docs" / "tradeoff.svg": render.tradeoff_svg(study),
        root / "docs" / "limits.svg": render.limits_svg(study),
        root / "docs" / "index.html": render.html(study),
        readme: render.fill_readme(readme.read_text(encoding="utf-8"), study),
    }
    for path, text in files.items():
        path.write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="detlab", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, run, help_text):
        sub = commands.add_parser(name, help=help_text)
        sub.set_defaults(run=run)
        if name != "report":
            sub.add_argument("--rule", default=DEFAULT_RULE)
        return sub

    test = command("test", cmd_test, "score a rule, and fail if it is over the limits")
    test.add_argument("--trials", type=int, default=100, help="trials per scenario")
    test.add_argument("--max-missed", type=float, default=0.12)
    test.add_argument("--max-false-alarms", type=float, default=0.08)
    tune = command("tune", cmd_tune, "search for the best settings within an alert budget")
    tune.add_argument("--budget", type=float, default=DEFAULT_BUDGET)
    demo = command("demo", cmd_demo, "replay one scenario and explain each alert")
    demo.add_argument("scenario", choices=list(SCENARIOS))
    demo.add_argument("--number", type=int, default=0)
    scan = command("scan", cmd_scan, "run a rule over a JSON Lines sign-in log")
    scan.add_argument("file")
    scan.add_argument("--source", choices=("native", "entra"), default="native")
    report = command("report", cmd_report, "rerun the full study and rewrite docs/")
    report.add_argument("--root", default=".")
    report.add_argument("--check", action="store_true", help="only verify the published results")
    args = parser.parse_args(argv)
    return args.run(args)
