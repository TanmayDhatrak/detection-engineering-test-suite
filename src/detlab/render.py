"""Draws the study results as SVG charts, a Markdown block and an interactive page."""

from __future__ import annotations

import json
from html import escape
from importlib import resources

from detlab.scenarios import SCENARIOS

SURFACE, INK, MUTED, GRID, AXIS = "#ffffff", "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE = "#257de0", "#f47230"
FONT = "system-ui, -apple-system, 'Segoe UI', sans-serif"
START, END = "<!-- results:start -->", "<!-- results:end -->"
X_LABELS = {
    "password_spray": "accounts targeted from one address",
    "password_guessing": "guesses at one account",
    "mfa_fatigue": "MFA prompts sent",
}


def percent(rate: float) -> str:
    return f"{rate * 100:.1f}%"


class _Svg:
    def __init__(self, width: int, height: int, title: str) -> None:
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
            f'width="{width}" height="{height}" role="img" font-family="{FONT}">',
            f"<title>{escape(title)}</title>",
            f'<rect width="{width}" height="{height}" rx="8" fill="{SURFACE}"/>',
        ]

    def text(self, x, y, value, size=12, fill=MUTED, anchor="start", weight=400) -> None:
        self.parts.append(
            f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
            f'text-anchor="{anchor}" font-weight="{weight}">{escape(str(value))}</text>'
        )

    def line(self, x1, y1, x2, y2, stroke=GRID, width=1.0) -> None:
        self.parts.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'stroke="{stroke}" stroke-width="{width}"/>'
        )

    def path(self, points, stroke) -> None:
        d = "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in points)
        self.parts.append(
            f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="2" '
            'stroke-linejoin="round" stroke-linecap="round"/>'
        )

    def dot(self, x, y, fill, radius=4.5) -> None:
        self.parts.append(
            f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{radius}" fill="{fill}" '
            f'stroke="{SURFACE}" stroke-width="2"/>'
        )

    def done(self) -> str:
        return "\n".join([*self.parts, "</svg>\n"])


def tradeoff_svg(study: dict) -> str:
    """Missed attacks against false alarms: the two rule families, and where v1 and v2 sit."""
    svg = _Svg(760, 430, "Missed attacks against false alarms for each rule")
    left, right, top, bottom = 64, 730, 84, 372

    def at(report):
        x = left + report["false_alarms"]["rate"] * (right - left)
        return x, bottom - report["missed"]["rate"] * (bottom - top)

    svg.text(
        24, 32, "At every alert budget, adding context misses fewer attacks", 17, INK, weight=600
    )
    svg.text(
        24, 54, "Closer to the bottom-left corner is better. Each dot is one alert budget.", 13
    )
    for step in range(0, 101, 25):
        y = bottom - step / 100 * (bottom - top)
        x = left + step / 100 * (right - left)
        svg.line(left, y, right, y, AXIS if step == 0 else GRID)
        svg.text(left - 8, y + 4, f"{step}%", anchor="end")
        svg.text(x, bottom + 18, f"{step}%", anchor="middle")
    svg.text(left, top - 10, "Attacks missed")
    svg.text(right, bottom + 40, "Innocent trials that raised a false alarm", anchor="end")
    for kind, colour in (("counts", ORANGE), ("context", BLUE)):
        points = sorted({at(row[kind]) for row in study["frontier"]})
        svg.path(points, colour)
        for x, y in points:
            svg.dot(x, y, colour, 4)
    for name, label, dx, dy, anchor in (
        ("v1", "v1: five failures, then a success", 12, 4, "start"),
        ("v2", "v2: any one signal", 6, -14, "end"),
    ):
        x, y = at(study["rules"][name])
        svg.dot(x, y, MUTED, 6)
        svg.text(x + dx, y + dy, label, 13, INK, anchor)
    x, y = at(study["rules"]["v3"])
    svg.dot(x, y, BLUE, 8)
    svg.line(x + 10, y, left + 160, y, AXIS)
    svg.text(left + 166, y + 4, "v3: the chosen rule", 13, INK, weight=600)
    for lx, colour, label in (
        (left + 330, BLUE, "Behaviour + context"),
        (left + 500, ORANGE, "Counts only, tuned the same"),
    ):
        svg.line(lx - 16, top - 14, lx, top - 14, colour, 2)
        svg.text(lx + 6, top - 10, label)
    return svg.done()


def limits_svg(study: dict) -> str:
    """Three small charts: how loud an attack must be before the rule sees it."""
    svg = _Svg(760, 300, "Share of attacks caught as each attack gets louder")
    svg.text(24, 32, "Where the rule goes blind", 17, INK, weight=600)
    svg.text(24, 54, "Share of attacks caught as each attack gets louder", 13)
    top, bottom, width = 108, 236, 192
    for n, (scenario, points) in enumerate(study["limits"].items()):
        left = 58 + n * 240
        svg.text(left, top - 20, SCENARIOS[scenario].title, 13, INK, weight=600)
        for step in (0, 50, 100):
            y = bottom - step / 100 * (bottom - top)
            svg.line(left, y, left + width, y, AXIS if step == 0 else GRID)
            if n == 0:
                svg.text(left - 8, y + 4, f"{step}%", anchor="end")
        most = points[-1]["level"]
        place = [(left + p["level"] / most * width, p) for p in points]
        svg.path([(x, bottom - p["rate"] * (bottom - top)) for x, p in place], BLUE)
        for x, p in place:
            svg.dot(x, bottom - p["rate"] * (bottom - top), BLUE, 4)
            svg.text(x, bottom + 18, p["level"], 11, anchor="middle")
        svg.text(left + width / 2, bottom + 40, X_LABELS[scenario], 12, anchor="middle")
    return svg.done()


def markdown(study: dict) -> str:
    rules = study["rules"]
    names = {"v1": "v1 static", "v2": "v2 sensitive", "v3": "**v3 context**"}
    lines = [
        "| Rule | Attacks missed | False alarms | Caught before the attacker got in |",
        "|---|---:|---:|---:|",
    ]
    for key, name in names.items():
        r = rules[key]
        cells = [
            f"{percent(r[m]['rate'])} ({percent(r[m]['low'])} to {percent(r[m]['high'])})"
            for m in ("missed", "false_alarms", "caught_before_success")
        ]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    total = study["trials"]["final"] * 3
    lines += [
        "",
        f"Measured on {total:,} attack trials and {total:,} innocent trials that were never used "
        "for tuning. Brackets show 95% confidence intervals.",
        "",
        "| Scenario | What is counted | v1 | v2 | **v3** |",
        "|---|---|---:|---:|---:|",
    ]
    for scenario in SCENARIOS.values():
        kind = "attack missed" if scenario.is_attack else "false alarm"
        cells = " | ".join(percent(rules[k]["scenarios"][scenario.id]["rate"]) for k in names)
        lines.append(f"| {scenario.title} | {kind} | {cells} |")
    return "\n".join(lines)


def ablation_markdown(study: dict) -> str:
    lines = ["| Signal removed | Attacks missed | False alarms |", "|---|---:|---:|"]
    rows = {"*(none)*": study["rules"]["v3"]}
    rows |= {f"`{signal}`": report for signal, report in study["ablation"].items()}
    for name, r in rows.items():
        missed, false_alarms = percent(r["missed"]["rate"]), percent(r["false_alarms"]["rate"])
        lines.append(f"| {name} | {missed} | {false_alarms} |")
    return "\n".join(lines)


def fill_readme(readme: str, study: dict) -> str:
    before, rest = readme.split(START)
    _, after = rest.split(END)
    block = (
        f"{markdown(study)}\n\n![Missed attacks against false alarms](docs/tradeoff.svg)\n\n"
        f"### Does every signal earn its place?\n\n{ablation_markdown(study)}\n\n"
        "![Where the rule goes blind](docs/limits.svg)"
    )
    return f"{before}{START}\n{block}\n{END}{after}"


def html(study: dict) -> str:
    template = resources.files("detlab").joinpath("report.html").read_text(encoding="utf-8")
    scenarios = {
        s.id: {"title": s.title, "attack": s.is_attack, "summary": s.summary, "mitre": s.mitre}
        for s in SCENARIOS.values()
    }
    data = json.dumps({"study": study, "scenarios": scenarios}, separators=(",", ":"))
    return template.replace("__DATA__", data.replace("<", "\\u003c"))
