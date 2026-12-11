#!/usr/bin/env python3
"""Summarise a login log offline and flag a few brute-force patterns.

Input is a CSV with the columns: timestamp,user,source_ip,result
(result is "success" or "failure"). The tool never touches the network and
uses only the Python standard library, so it is safe to run on a laptop.

It reports three defensive signals:
  * repeated failures for one account inside a short time window
  * a successful login shortly after such a burst (possible guessing success)
  * one source IP failing against several different accounts (password spraying)
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

TIMESTAMP_FORMATS = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
)
REQUIRED_COLUMNS = {"timestamp", "user", "source_ip", "result"}


@dataclass(frozen=True)
class Attempt:
    """One login attempt from the log."""

    when: datetime
    user: str
    source_ip: str
    success: bool


def parse_timestamp(value: str) -> datetime:
    """Parse the timestamp formats the tool accepts."""
    text = (value or "").strip()
    for fmt in TIMESTAMP_FORMATS:
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError(f"unrecognised timestamp {value!r}")


def load_attempts(path: Path) -> tuple[list[Attempt], list[str]]:
    """Read the CSV and return valid attempts plus a list of skipped lines."""
    attempts: list[Attempt] = []
    skipped: list[str] = []

    with path.open(newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED_COLUMNS - set(reader.fieldnames or set())
        if missing:
            raise ValueError(f"{path}: missing column(s) {sorted(missing)}")

        for line_no, row in enumerate(reader, start=2):
            result = (row.get("result") or "").strip().lower()
            user = (row.get("user") or "").strip()
            source_ip = (row.get("source_ip") or "").strip()
            if result not in {"success", "failure"}:
                skipped.append(f"line {line_no}: unknown result {result!r}")
                continue
            if not user or not source_ip:
                skipped.append(f"line {line_no}: empty user or source_ip")
                continue
            try:
                when = parse_timestamp(row.get("timestamp") or "")
            except ValueError as exc:
                skipped.append(f"line {line_no}: {exc}")
                continue
            attempts.append(Attempt(when, user, source_ip, result == "success"))

    attempts.sort(key=lambda a: (a.when, a.user))
    return attempts, skipped


def find_bursts(
    attempts: list[Attempt], window: timedelta, threshold: int
) -> list[dict]:
    """Failures for one account that fit inside `window` at least `threshold` times."""
    failures: dict[str, list[datetime]] = defaultdict(list)
    for attempt in attempts:
        if not attempt.success:
            failures[attempt.user].append(attempt.when)

    bursts: list[dict] = []
    for user, times in failures.items():
        times.sort()
        start = 0
        best: dict | None = None
        for end, end_time in enumerate(times):
            while end_time - times[start] > window:
                start += 1
            count = end - start + 1
            if count >= threshold and (best is None or count > best["failures"]):
                best = {
                    "user": user,
                    "failures": count,
                    "window_start": times[start].isoformat() + "Z",
                    "window_end": end_time.isoformat() + "Z",
                }
        if best:
            bursts.append(best)

    bursts.sort(key=lambda b: (-b["failures"], b["user"]))
    return bursts


def find_success_after_burst(
    attempts: list[Attempt], window: timedelta, threshold: int
) -> list[dict]:
    """Successful logins that came soon after repeated failures for the same account."""
    failures: dict[str, list[datetime]] = defaultdict(list)
    for attempt in attempts:
        if not attempt.success:
            failures[attempt.user].append(attempt.when)

    found: list[dict] = []
    for attempt in attempts:
        if not attempt.success:
            continue
        recent = [
            t for t in failures[attempt.user] if timedelta(0) <= attempt.when - t <= window
        ]
        if len(recent) >= threshold:
            found.append(
                {
                    "user": attempt.user,
                    "time": attempt.when.isoformat() + "Z",
                    "source_ip": attempt.source_ip,
                    "failures_before": len(recent),
                }
            )
    found.sort(key=lambda item: (item["time"], item["user"]))
    return found


def find_ip_spray(attempts: list[Attempt], min_users: int) -> list[dict]:
    """Source IPs that failed against several different accounts."""
    targets: dict[str, set[str]] = defaultdict(set)
    counts: Counter[str] = Counter()
    for attempt in attempts:
        if attempt.success:
            continue
        targets[attempt.source_ip].add(attempt.user)
        counts[attempt.source_ip] += 1

    spray = [
        {"source_ip": ip, "users": len(users), "failures": counts[ip]}
        for ip, users in targets.items()
        if len(users) >= min_users
    ]
    spray.sort(key=lambda item: (-item["users"], -item["failures"], item["source_ip"]))
    return spray


def build_report(
    path: Path,
    attempts: list[Attempt],
    skipped: list[str],
    window_minutes: int,
    threshold: int,
    spray_users: int,
    top: int,
) -> dict:
    """Build the summary as a plain dict so it can be printed or dumped as JSON."""
    window = timedelta(minutes=window_minutes)
    failures = [a for a in attempts if not a.success]
    successes = [a for a in attempts if a.success]

    failure_counts = Counter(a.user for a in failures)
    ip_counts = Counter(a.source_ip for a in failures)

    bursts = find_bursts(attempts, window, threshold)
    after_burst = find_success_after_burst(attempts, window, threshold)
    spray = find_ip_spray(attempts, spray_users)

    return {
        "source_file": str(path),
        "window_minutes": window_minutes,
        "failure_threshold": threshold,
        "totals": {
            "attempts": len(attempts),
            "success": len(successes),
            "failure": len(failures),
            "unique_users": len({a.user for a in attempts}),
            "unique_source_ips": len({a.source_ip for a in attempts}),
            "first_seen": attempts[0].when.isoformat() + "Z" if attempts else None,
            "last_seen": attempts[-1].when.isoformat() + "Z" if attempts else None,
        },
        "top_failing_users": [
            {"user": user, "failures": count} for user, count in failure_counts.most_common(top)
        ],
        "top_failing_ips": [
            {"source_ip": ip, "failures": count} for ip, count in ip_counts.most_common(top)
        ],
        "bursts": bursts,
        "success_after_burst": after_burst,
        "ip_spray": spray,
        "skipped_lines": skipped,
        "alert_count": len(bursts) + len(after_burst) + len(spray),
    }


def format_report(report: dict) -> str:
    """Render the report as short, readable text."""
    totals = report["totals"]
    lines = [
        f"Login log summary: {report['source_file']}",
        f"  attempts {totals['attempts']}  success {totals['success']}  failure {totals['failure']}",
        f"  users {totals['unique_users']}  source IPs {totals['unique_source_ips']}",
        f"  time range {totals['first_seen']} to {totals['last_seen']}",
        "",
        "Failures per user (top):",
    ]
    if report["top_failing_users"]:
        for row in report["top_failing_users"]:
            lines.append(f"  {row['user']:<12} {row['failures']:>3}")
    else:
        lines.append("  none")

    lines.append("")
    lines.append("Failures per source IP (top):")
    if report["top_failing_ips"]:
        for row in report["top_failing_ips"]:
            lines.append(f"  {row['source_ip']:<16} {row['failures']:>3}")
    else:
        lines.append("  none")

    lines.append("")
    lines.append(f"Repeated failures inside {report['window_minutes']} minutes "
                 f"(threshold {report['failure_threshold']}):")
    if report["bursts"]:
        for burst in report["bursts"]:
            lines.append(
                f"  {burst['user']:<12} {burst['failures']} failures "
                f"{burst['window_start']} to {burst['window_end']}"
            )
    else:
        lines.append("  none")

    lines.append("")
    lines.append("Successful login soon after repeated failures:")
    if report["success_after_burst"]:
        for row in report["success_after_burst"]:
            lines.append(
                f"  {row['user']:<12} {row['time']} from {row['source_ip']} "
                f"after {row['failures_before']} failures"
            )
    else:
        lines.append("  none")

    lines.append("")
    lines.append("One IP failing against several accounts:")
    if report["ip_spray"]:
        for row in report["ip_spray"]:
            lines.append(
                f"  {row['source_ip']:<16} {row['users']} accounts, {row['failures']} failures"
            )
    else:
        lines.append("  none")

    if report["skipped_lines"]:
        lines.append("")
        lines.append(f"Skipped {len(report['skipped_lines'])} malformed line(s):")
        for note in report["skipped_lines"][:10]:
            lines.append(f"  {note}")

    lines.append("")
    lines.append(f"Signals found: {report['alert_count']}")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Summarise an offline login log and flag guessing patterns."
    )
    parser.add_argument("logfile", type=Path, help="CSV file with timestamp,user,source_ip,result")
    parser.add_argument("--window", type=int, default=15,
                        help="minutes in the sliding window (default 15)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures per window that count as a burst (default 5)")
    parser.add_argument("--spray-users", type=int, default=3,
                        help="distinct accounts one IP must fail against to be flagged (default 3)")
    parser.add_argument("--top", type=int, default=5, help="rows in the top lists (default 5)")
    parser.add_argument("--json", type=Path, help="also write the full report as JSON here")
    parser.add_argument("--fail-on-alert", action="store_true",
                        help="exit with code 1 when any signal is found")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        attempts, skipped = load_attempts(args.logfile)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = build_report(
        args.logfile, attempts, skipped, args.window, args.threshold, args.spray_users, args.top
    )
    print(format_report(report))

    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"\nJSON report written to {args.json}")

    if args.fail_on_alert and report["alert_count"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
