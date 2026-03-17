
"""
Professional log analyzer for Apache/Nginx-style access logs.

Features
--------
- Parses common access log lines with regex.
- Aggregates traffic statistics.
- Detects suspicious IP addresses based on repeated 4xx/5xx activity.
- Exports a JSON report.
- Provides a clean CLI with type hints and structured code.

Example
-------
python log_analyzer.py access.log --top 10 --json report.json
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

# Supports common Apache/Nginx combined log formats.
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: \S+)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass(slots=True)
class LogEntry:
    ip: str
    timestamp: datetime
    method: str
    path: str
    status: int
    size: int
    referrer: str | None = None
    user_agent: str | None = None


@dataclass(slots=True)
class Report:
    file: str
    total_requests: int
    unique_ips: int
    methods: dict[str, int]
    status_codes: dict[str, int]
    top_paths: list[tuple[str, int]]
    top_ips: list[tuple[str, int]]
    suspicious_ips: list[tuple[str, int]]
    total_bytes_sent: int
    time_range: dict[str, str | None]


class LogParseError(ValueError):
    """Raised when a log line cannot be parsed."""


class LogAnalyzer:
    def __init__(self) -> None:
        self.method_counts: Counter[str] = Counter()
        self.status_counts: Counter[int] = Counter()
        self.path_counts: Counter[str] = Counter()
        self.ip_counts: Counter[str] = Counter()
        self.failed_request_counts: defaultdict[str, int] = defaultdict(int)
        self.total_bytes_sent = 0
        self.total_requests = 0
        self.timestamps: list[datetime] = []

    @staticmethod
    def parse_line(line: str) -> LogEntry:
        match = LOG_PATTERN.match(line.strip())
        if not match:
            raise LogParseError(f"Could not parse log line: {line.strip()}")

        raw_size = match.group("size")
        size = int(raw_size) if raw_size.isdigit() else 0

        return LogEntry(
            ip=match.group("ip"),
            timestamp=datetime.strptime(match.group("timestamp"), TIME_FORMAT),
            method=match.group("method"),
            path=match.group("path"),
            status=int(match.group("status")),
            size=size,
            referrer=match.group("referrer"),
            user_agent=match.group("user_agent"),
        )

    def ingest(self, entries: Iterable[LogEntry]) -> None:
        for entry in entries:
            self.total_requests += 1
            self.total_bytes_sent += entry.size
            self.method_counts[entry.method] += 1
            self.status_counts[entry.status] += 1
            self.path_counts[entry.path] += 1
            self.ip_counts[entry.ip] += 1
            self.timestamps.append(entry.timestamp)

            if 400 <= entry.status < 600:
                self.failed_request_counts[entry.ip] += 1

    def build_report(self, file_name: str, top_n: int = 5, suspicious_threshold: int = 10) -> Report:
        suspicious_ips = [
            (ip, count)
            for ip, count in sorted(
                self.failed_request_counts.items(),
                key=lambda item: (-item[1], item[0]),
            )
            if count >= suspicious_threshold
        ]

        time_range = {
            "start": min(self.timestamps).isoformat() if self.timestamps else None,
            "end": max(self.timestamps).isoformat() if self.timestamps else None,
        }

        return Report(
            file=file_name,
            total_requests=self.total_requests,
            unique_ips=len(self.ip_counts),
            methods=dict(self.method_counts),
            status_codes={str(code): count for code, count in self.status_counts.items()},
            top_paths=self.path_counts.most_common(top_n),
            top_ips=self.ip_counts.most_common(top_n),
            suspicious_ips=suspicious_ips,
            total_bytes_sent=self.total_bytes_sent,
            time_range=time_range,
        )


def iter_log_entries(file_path: Path, skip_invalid: bool = False) -> Iterator[LogEntry]:
    with file_path.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                yield LogAnalyzer.parse_line(line)
            except LogParseError as exc:
                if skip_invalid:
                    print(f"Warning: line {line_number}: {exc}")
                    continue
                raise


def write_json_report(report: Report, output_path: Path) -> None:
    with output_path.open("w", encoding="utf-8") as file:
        json.dump(asdict(report), file, indent=2, ensure_ascii=False)


def print_report(report: Report) -> None:
    print(f"\nLog report for: {report.file}")
    print("-" * 60)
    print(f"Total requests     : {report.total_requests}")
    print(f"Unique IPs         : {report.unique_ips}")
    print(f"Total bytes sent   : {report.total_bytes_sent}")
    print(f"Time range         : {report.time_range['start']} -> {report.time_range['end']}")

    print("\nRequest methods:")
    for method, count in report.methods.items():
        print(f"  {method:<10} {count}")

    print("\nStatus codes:")
    for status, count in sorted(report.status_codes.items(), key=lambda item: int(item[0])):
        print(f"  {status:<10} {count}")

    print("\nTop paths:")
    for path, count in report.top_paths:
        print(f"  {path:<30} {count}")

    print("\nTop IPs:")
    for ip, count in report.top_ips:
        print(f"  {ip:<20} {count}")

    print("\nSuspicious IPs (many failed requests):")
    if report.suspicious_ips:
        for ip, count in report.suspicious_ips:
            print(f"  {ip:<20} {count}")
    else:
        print("  None")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze Apache/Nginx-style access logs.")
    parser.add_argument("logfile", type=Path, help="Path to the access log file")
    parser.add_argument("--top", type=int, default=5, help="Number of top paths/IPs to display")
    parser.add_argument(
        "--threshold",
        type=int,
        default=10,
        help="Failed-request threshold for suspicious IP detection",
    )
    parser.add_argument("--json", type=Path, help="Write report as JSON to this file")
    parser.add_argument(
        "--skip-invalid",
        action="store_true",
        help="Skip invalid lines instead of stopping",
    )
    return parser


def main() -> None:
    parser = build_arg_parser()
    args = parser.parse_args()

    analyzer = LogAnalyzer()
    analyzer.ingest(iter_log_entries(args.logfile, skip_invalid=args.skip_invalid))
    report = analyzer.build_report(
        file_name=str(args.logfile),
        top_n=args.top,
        suspicious_threshold=args.threshold,
    )

    print_report(report)

    if args.json:
        write_json_report(report, args.json)
        print(f"\nJSON report written to: {args.json}")


if __name__ == "__main__":
    main()
