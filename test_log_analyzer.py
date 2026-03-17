from pathlib import Path

from log_analyzer import LogAnalyzer


def test_parse_line() -> None:
    line = (
        '127.0.0.1 - - [10/Oct/2000:13:55:36 +0000] '
        '"GET /index.html HTTP/1.1" 200 2326 '
        '"-" "Mozilla/5.0"'
    )
    entry = LogAnalyzer.parse_line(line)

    assert entry.ip == "127.0.0.1"
    assert entry.method == "GET"
    assert entry.path == "/index.html"
    assert entry.status == 200
    assert entry.size == 2326


def test_report_aggregation() -> None:
    lines = [
        '127.0.0.1 - - [10/Oct/2000:13:55:36 +0000] "GET / HTTP/1.1" 200 100',
        '127.0.0.2 - - [10/Oct/2000:13:56:36 +0000] "POST /login HTTP/1.1" 401 50',
        '127.0.0.2 - - [10/Oct/2000:13:57:36 +0000] "POST /login HTTP/1.1" 401 50',
    ]
    analyzer = LogAnalyzer()
    analyzer.ingest(LogAnalyzer.parse_line(line) for line in lines)
    report = analyzer.build_report("test.log", top_n=2, suspicious_threshold=2)

    assert report.total_requests == 3
    assert report.unique_ips == 2
    assert report.methods["GET"] == 1
    assert report.methods["POST"] == 2
    assert report.suspicious_ips == [("127.0.0.2", 2)]
