# Detection Engineering Test Suite

A sign-in detection rule, tuned against six test scenarios to balance missed attacks against
false alarms.

Three of the scenarios are attacks. The other three are the innocent situations that look most
like them, because catching a password spray is easy until the whole office mistypes a new
password on the same morning.

| Attack | Its innocent lookalike |
|---|---|
| **Password spray** ([T1110.003](https://attack.mitre.org/techniques/T1110/003/)): a few guesses against many accounts | **Office password reset**: many staff fail behind one shared address |
| **Password guessing** ([T1110.001](https://attack.mitre.org/techniques/T1110/001/)): many guesses at one account, fast or slow | **Forgotten password**: one person fails up to 12 times, sometimes from a new phone |
| **MFA fatigue** ([T1621](https://attack.mitre.org/techniques/T1621/)): repeated prompts until the user gives in | **Business traveller**: a new country, missed prompts, a VPN that looks like impossible travel |

## Results

- **v1** is the textbook rule: five failures, then a success. It misses most attacks.
- **v2** is the usual reaction: alert on any one signal. It catches nearly everything and is
  unusable, because it also fires on nearly everything.
- **v3** scores attack behaviour *together with* context, such as an unfamiliar device or country.

<!-- results:start -->
| Rule | Attacks missed | False alarms | Caught before the attacker got in |
|---|---:|---:|---:|
| v1 static | 89.2% (87.5% to 90.7%) | 13.9% (12.2% to 15.7%) | 0.0% (0.0% to 0.4%) |
| v2 sensitive | 0.7% (0.4% to 1.2%) | 99.9% (99.5% to 100.0%) | 98.9% (98.0% to 99.4%) |
| **v3 context** | 8.7% (7.3% to 10.2%) | 4.7% (3.8% to 5.9%) | 89.0% (86.7% to 90.9%) |

Measured on 1,500 attack trials and 1,500 innocent trials that were never used for tuning. Brackets show 95% confidence intervals.

| Scenario | What is counted | v1 | v2 | **v3** |
|---|---|---:|---:|---:|
| Password spray | attack missed | 100.0% | 1.8% | 7.8% |
| Office password reset | false alarm | 27.8% | 100.0% | 0.0% |
| Password guessing | attack missed | 67.6% | 0.2% | 10.2% |
| Forgotten password | false alarm | 13.8% | 100.0% | 4.6% |
| MFA fatigue | attack missed | 100.0% | 0.0% | 8.0% |
| Business traveller | false alarm | 0.0% | 99.6% | 9.6% |

![Missed attacks against false alarms](docs/tradeoff.svg)

### Does every signal earn its place?

| Signal removed | Attacks missed | False alarms |
|---|---:|---:|
| *(none)* | 8.7% | 4.7% |
| `password_spray` | 32.5% | 4.7% |
| `password_guessing` | 30.3% | 3.2% |
| `mfa_fatigue` | 24.9% | 4.0% |
| `new_device` | 29.4% | 1.1% |
| `new_ip` | 29.4% | 1.1% |
| `new_country` | 13.3% | 2.5% |
| `impossible_travel` | 13.3% | 2.5% |
| `trusted_device` | 8.7% | 10.7% |

![Where the rule goes blind](docs/limits.svg)
<!-- results:end -->

v1 and v2 are easy to beat, so the orange line is the fairer opponent: a rule that only counts
failures, tuned by the same search to the same alert budgets.

Two things the tables show about v3:

- `new_device` and `new_ip` score the same when removed. In this simulation they always appear
  together for attackers, so the data cannot say which of them matters more.
- An attacker who stays under the tuned limits, with fewer than 10 guesses or 4 prompts, is
  usually missed. When a quiet attack is caught, it is because the attacker got the password right
  from somewhere the user could not have travelled to.

## Try it

Needs Python 3.10 or newer.

```bash
pip install -e ".[dev]"

detlab demo password_spray --number 1        # replay one attack and see why it alerted
detlab demo office_rush                      # its innocent lookalike: no alert
detlab demo business_traveller               # an innocent trip that does cause a false alarm
detlab scan examples/signins.jsonl           # run the rule over a log file
detlab test                                  # score the rule; exits 1 if it is over the limits
detlab tune --budget 0.02                    # find the best settings for a quieter rule
detlab report                                # rerun the whole study (about a minute)
pytest
```

Every alert explains itself:

```text
ALERT  2026-01-12 08:46:44Z  score 5  user:user07@example.com
       user07@example.com from 203.0.113.132 (SG), outcome: mfa_denied
       because: mfa_fatigue (+2), new_device (+1), new_ip (+1), new_country (+1)
```

Open `docs/index.html` in a browser for the interactive version of the results, where you set a
false alarm budget and see what it costs.

`detlab scan --source entra` reads sign-in records in the Microsoft Graph `signIn` format, one JSON
object per line. That reader is tested on hand-written records, not on a live tenant.

## How it works

Rules are YAML files in [`rules/`](rules). Each signal adds or subtracts points, and the rule
alerts when the total reaches `alert_at`:

```yaml
- id: password_spray
  weight: 2
  mitre: T1110.003
  when:
    ip_failed_users: {gte: 3}
    ip_failure_ratio: {gte: 0.5}
```

1. **Simulate.** Each trial is a week of ordinary sign-ins for a 30-person company, including typos
   and stray guesses from the internet, followed by one scenario. Attack size, speed, number of
   addresses and country all vary.
2. **Tune.** A grid search tries every combination of settings on 1,800 tuning trials. Among those
   that raise a false alarm in at most 5% of innocent trials, it keeps the one that misses the fewest
   attacks.
3. **Measure.** The chosen rule is scored on 3,000 separate trials. Those are the numbers above.

What keeps the numbers honest:

- The rule never sees a label. Events have no field for it, and a test checks that.
- An alert only counts as a catch if it lands on one of the attacker's own sign-ins.
- A test fails if the rule file differs from what the tuner picks.
- CI reruns the study and fails if the published results do not reproduce exactly.
- The tuner's fast search is checked against the real rule engine.

## Mistakes that changed the design

- **One stray guess set off an alert.** An early v3 gave points for impossible travel on *failed*
  sign-ins, so a single wrong password from abroad was enough. The simulation had no stray internet
  guesses, so the numbers looked great. Adding them, and counting travel only once the password was
  right, raised missed attacks from 5.5% to the figure above. The first holdout set had already been
  seen by then, so the final results use a new one.
- **The traveller was in two places.** Simulated travellers kept signing in from home, which made
  every trip look impossible and every rule look worse. There is now a test for it.

## Limits

- **All data is synthetic, and the same project wrote both the attacks and the rule.** The results
  compare rules with each other. They do not predict rates on a real network, where the settings
  would need tuning again on real sign-ins.
- The false alarm rate is per innocent *lookalike*, the hardest cases, not per ordinary sign-in.
- A device becomes trusted 24 hours after its first successful sign-in, so an intruder who goes
  unnoticed for a day starts to look familiar.
- Accounts with no history get no context signals, which leaves new starters less protected.
- Stolen session tokens and consent phishing do not produce these sign-in patterns and are out of
  scope.

## Layout

```text
rules/               the three rule versions
src/detlab/
  scenarios.py       simulated company, attacks and lookalikes
  features.py        sliding windows, account history, travel speed
  rule.py            rule loading, scoring and alerts
  evaluate.py        missed attacks, false alarms, confidence intervals
  tune.py            grid search within an alert budget
  study.py           the full experiment
  render.py          charts, tables and the interactive page
tests/
docs/                generated results
```

## Licence

MIT
