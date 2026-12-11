# login-log-summarizer

A small offline Python tool that reads a login log and points out the three
things worth looking at first when triaging failed logins:

- repeated failures for one account inside a short time window (guessing)
- a successful login soon after those failures (possible guessing success)
- one source IP failing against several different accounts (password spraying)

Standard library only, no network access, no accounts, no external services.
The bundled sample log is synthetic.

## Why it exists

This is a learning project about the first step of alert triage: turning a raw
authentication log into a short list a human can check. The rules are
deliberately simple and readable, so the logic can be explained line by line
in an interview or a viva.

## Quick start

```bash
python3 login_summary.py sample_data/login_attempts.csv
```

Write the full result as JSON as well:

```bash
python3 login_summary.py sample_data/login_attempts.csv --json report.json
```

Use it in a script or a cron job by making it fail when anything is flagged:

```bash
python3 login_summary.py sample_data/login_attempts.csv --fail-on-alert
echo "exit code: $?"
```

## Example output

Real run on the bundled sample file (`sample_data/login_attempts.csv`, 40
synthetic attempts on 2026-03-01):

```text
Login log summary: sample_data/login_attempts.csv
  attempts 40  success 17  failure 23
  users 6  source IPs 6
  time range 2026-03-01T09:00:00Z to 2026-03-01T18:05:00Z

Failures per user (top):
  carol          6
  alice          6
  frank          4
  bob            3
  dave           2

Failures per source IP (top):
  198.51.100.7       7
  192.0.2.10         6
  203.0.113.5        5
  203.0.113.9        2
  198.51.100.44      2

Repeated failures inside 15 minutes (threshold 5):
  alice        6 failures 2026-03-01T10:02:00Z to 2026-03-01T10:11:00Z

Successful login soon after repeated failures:
  alice        2026-03-01T10:12:00Z from 192.0.2.10 after 6 failures

One IP failing against several accounts:
  203.0.113.5      4 accounts, 5 failures

Signals found: 3
```

`carol` has the same number of failures as `alice` but no burst, because her
failures are spread across the day. That difference is the point of the tool:
a raw count hides it, a time window does not.

## Input format

A CSV with a header row and these columns:

| Column | Meaning | Example |
| --- | --- | --- |
| `timestamp` | when the attempt happened, UTC | `2026-03-01T10:02:00Z` |
| `user` | the account being tried | `alice` |
| `source_ip` | where the attempt came from | `192.0.2.10` |
| `result` | `success` or `failure` | `failure` |

Malformed rows (bad timestamp, unknown result, empty user or IP) are skipped
and counted in the report instead of stopping the run.

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--window` | `15` | minutes in the sliding window |
| `--threshold` | `5` | failures inside one window that count as a burst |
| `--spray-users` | `3` | distinct accounts one IP must fail against to be flagged |
| `--top` | `5` | rows shown in the top lists |
| `--json PATH` | off | also write the full report as JSON |
| `--fail-on-alert` | off | exit with code 1 when any signal is found |

Exit codes: `0` normal, `1` with `--fail-on-alert` when signals exist,
`2` on a missing file or bad input.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

12 tests cover loading, malformed rows, burst detection, the
success-after-burst case, IP spraying, the JSON report and the CLI exit codes.

## Limits

- It is not a SIEM and has no baseline or anomaly scoring. The rules are fixed
  thresholds, so they need tuning per environment.
- No IP reputation, no geo lookup, no rate limiting. It never makes a network
  call on purpose, which is why it can run on an isolated machine.
- Timestamps must be UTC. Local-time logs need converting first.
- Nothing here writes to any system; it only reads a file and prints a report.

## Sample data

Everything in `sample_data/` is invented: the six usernames are placeholders
and every IP address comes from the documentation ranges reserved by
RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which are never
assigned to real hosts.

## AI assistance

The initial version of this code, its tests, the sample data and this README
were written with help from an AI assistant (Instinct). The tests pass when
run with the command above, but the author has not independently built,
reviewed or audited the code line by line. Treat it as a learning project,
not production software.
