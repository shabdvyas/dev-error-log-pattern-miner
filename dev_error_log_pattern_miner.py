"""Mine recurring patterns out of raw application error logs.

Each log line is parsed into timestamp/level/service/message, then the
message is normalised into a template by masking variable parts (ids,
numbers, IPs, emails, paths, quoted strings). Lines sharing a template
form one pattern, so thousands of noisy errors collapse into a ranked
list of distinct problems with counts, services and example lines.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field

LOG_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<time>\d{2}):(?P<minute>\d{2}):\d{2} "
    r"(?P<level>DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL) "
    r"\[(?P<service>[\w-]+)\] (?P<message>.*)$")

# Order matters: mask structured tokens before bare numbers.
MASK_RULES = [
    (re.compile(r"[\w.]+@[\w-]+\.[\w.]+"), "<EMAIL>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", re.I), "<UUID>"),
    (re.compile(r"https?://\S+"), "<URL>"),
    (re.compile(r"'[^']*'|\"[^\"]*\""), "<STR>"),
    (re.compile(r"/[\w./-]+"), "<PATH>"),
    (re.compile(r"\b\d+(?:\.\d+)?\s?(?:ms|s|MB|KB|%)\b"), "<MEASURE>"),
    (re.compile(r"\b\d+\b"), "<NUM>"),
]


@dataclass
class LogEntry:
    date: str
    hour: int
    level: str
    service: str
    message: str
    template: str


@dataclass
class Pattern:
    template: str
    count: int = 0
    levels: Counter = field(default_factory=Counter)
    services: Counter = field(default_factory=Counter)
    first_seen: str = ""
    example: str = ""


def normalise(message):
    """Replace variable tokens with placeholders to form a template."""
    template = message
    for pattern, placeholder in MASK_RULES:
        template = pattern.sub(placeholder, template)
    return re.sub(r"\s+", " ", template).strip()


def parse_line(line):
    """Parse one log line, returning a LogEntry or None if unparseable."""
    match = LOG_RE.match(line.strip())
    if not match:
        return None
    parts = match.groupdict()
    return LogEntry(date=parts["date"], hour=int(parts["time"]),
                    level=parts["level"], service=parts["service"],
                    message=parts["message"],
                    template=normalise(parts["message"]))


def mine_patterns(lines, min_count=1):
    """Group lines into Patterns sorted by frequency, plus skip count."""
    patterns, skipped = {}, 0
    for line in lines:
        entry = parse_line(line)
        if entry is None:
            skipped += 1
            continue
        pattern = patterns.setdefault(entry.template,
                                      Pattern(template=entry.template))
        pattern.count += 1
        pattern.levels[entry.level] += 1
        pattern.services[entry.service] += 1
        if not pattern.example:
            pattern.example = entry.message
            pattern.first_seen = f"{entry.date} {entry.hour:02d}:00"
    ranked = sorted((p for p in patterns.values() if p.count >= min_count),
                    key=lambda p: -p.count)
    return ranked, skipped


def hourly_histogram(lines):
    """Count ERROR/CRITICAL entries per hour to spot incident windows."""
    hours = Counter()
    for line in lines:
        entry = parse_line(line)
        if entry and entry.level in {"ERROR", "CRITICAL"}:
            hours[entry.hour] += 1
    return dict(sorted(hours.items()))


SAMPLE_LOG = """2026-12-21 09:02:11 INFO [api] GET /users/42 completed in 120ms
2026-12-21 09:05:40 ERROR [api] Database timeout after 3000ms for query on 'orders'
2026-12-21 09:07:02 ERROR [api] Database timeout after 5120ms for query on 'users'
2026-12-21 09:11:19 WARN [auth] Failed login for user aarav@example.com from 192.168.1.10
2026-12-21 09:12:55 WARN [auth] Failed login for user meera@test.in from 10.0.0.7
2026-12-21 09:13:31 WARN [auth] Failed login for user rohan@mail.com from 172.16.0.3
2026-12-21 10:01:08 ERROR [payments] Payment 88213 declined: card expired 2024
2026-12-21 10:04:47 ERROR [payments] Payment 90177 declined: card expired 2023
2026-12-21 10:20:15 CRITICAL [api] Unhandled exception in /srv/app/handler.py line 318
2026-12-21 10:21:02 CRITICAL [worker] Unhandled exception in /srv/app/jobs.py line 97
2026-12-21 11:30:00 INFO [api] GET /health completed in 4ms
this line is not a structured log entry
2026-12-21 11:45:22 ERROR [api] Database timeout after 2980ms for query on 'orders'"""


def demo():
    lines = SAMPLE_LOG.splitlines()
    patterns, skipped = mine_patterns(lines)
    print(f"Mined {len(patterns)} patterns from {len(lines)} lines "
          f"({skipped} unparseable)\n")
    for rank, pattern in enumerate(patterns, start=1):
        levels = ", ".join(f"{k}={v}" for k, v in pattern.levels.items())
        services = ", ".join(pattern.services)
        print(f"{rank}. x{pattern.count}  {pattern.template}")
        print(f"   levels: {levels} | services: {services} | "
              f"first: {pattern.first_seen}")
        print(f"   e.g. {pattern.example}")
    print("\nErrors per hour:", hourly_histogram(lines))
    repeated, _ = mine_patterns(lines, min_count=2)
    print(f"Patterns seen 2+ times: {len(repeated)} "
          "- fix the database timeout and login failures first.")


if __name__ == "__main__":
    demo()
