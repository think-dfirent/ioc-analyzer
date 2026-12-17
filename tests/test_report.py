"""Display rules from CLAUDE.md Decisions: missing provider data shows as
"Unknown"/"Unavailable", never as None, and a real 0 stays 0."""

import io

import pytest

from ioc_analyzer import report
from ioc_analyzer.normalization import (
    normalize_domain_result,
    normalize_file_result,
    normalize_ip_result,
)
from ioc_analyzer.report import (
    clean_text,
    color_text,
    print_analysis,
    set_color,
    show,
)


def test_show_keeps_zero_and_hides_missing():
    assert show(0) == "0"
    assert show(None) == "Unknown"
    assert show("") == "Unknown"
    assert show(15169, "AS{}") == "AS15169"
    assert show(None, "AS{}") == "Unknown"


def test_ip_with_missing_fields_shows_unknown_but_keeps_zero(capsys):
    vt = {"analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70}}
    abuse = {"abuse_confidence": 0, "total_reports": 0}

    print_analysis(normalize_ip_result(vt, abuse, "203.0.113.7"))

    out = capsys.readouterr().out
    assert "None" not in out
    assert "Reputation     : Unknown" in out
    assert "ASN            : Unknown" in out
    assert "Reports        : 0" in out


def test_domain_with_missing_fields_shows_unknown(capsys):
    print_analysis(normalize_domain_result({"artifact": "example.com"}))

    out = capsys.readouterr().out
    assert "None" not in out
    assert "Registrar      : Unknown" in out


def test_file_with_missing_fields_shows_unknown(capsys):
    vt = {"artifact": "a" * 64, "analysis_stats": {"malicious": 3, "undetected": 60}}

    print_analysis(normalize_file_result(vt))

    out = capsys.readouterr().out
    assert "None" not in out
    assert "Size           : Unknown" in out
    assert "Threat Label   : Unknown" in out


def test_vt_missing_count_shows_unknown(capsys):
    print_analysis(normalize_domain_result({"artifact": "example.com"}))

    out = capsys.readouterr().out
    assert "Malicious     : Unknown" in out
    assert "Unavailable" not in out


class FakeTerminal:
    def isatty(self):
        return True


@pytest.fixture
def terminal(monkeypatch):
    # Test our on/off rule, not Windows console setup, so pretend to be POSIX.
    monkeypatch.setattr(report.os, "name", "posix")
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setattr(report, "_color_enabled", True)  # restored after each test
    return FakeTerminal()


def test_terminal_gets_color_by_default(terminal):
    assert color_text("x", "danger", stream=terminal) == "\033[1;31mx\033[0m"


def test_set_color_false_gives_plain_text(terminal):
    set_color(False)
    assert color_text("x", "danger", stream=terminal) == "x"


def test_no_color_variable_gives_plain_text(terminal, monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    assert color_text("x", "danger", stream=terminal) == "x"


def abuse_report(**changes):
    return {
        "reported_at": "2026-12-17T03:54:16+00:00",
        "reporter_country": "ID",
        "categories": ["Port Scan"],
        "comment": "Honeypot hit",
        **changes,
    }


def print_ip(capsys, **abuse):
    print_analysis(normalize_ip_result(None, abuse, "203.0.113.7"))
    return capsys.readouterr().out


def test_ip_shows_hostnames_categories_and_recent_reports(capsys):
    reports = [
        abuse_report(categories=["Port Scan", "SSH"]),
        abuse_report(comment=""),
    ]
    out = print_ip(capsys, hostnames=["a.example", "b.example"], reports=reports)

    assert "Hostname(s)    : a.example, b.example" in out
    assert "Top categories : Port Scan (2), SSH (1)" in out
    assert (
        "[ Recent Reports (2/2) ]\n"
        "12-17 03:54 ID Port Scan, SSH\n"
        "    Honeypot hit\n"
        "12-17 03:54 ID Port Scan\n"
        "\n"
    ) in out


def test_only_the_newest_reports_are_shown(capsys):
    out = print_ip(capsys, reports=[abuse_report()] * 20)
    assert "[ Recent Reports (8/20) ]" in out
    assert out.count("Honeypot hit") == 8


def test_missing_and_empty_reports_look_different(capsys):
    missing = print_ip(capsys, total_reports=3)
    assert "Top categories : Unknown" in missing
    assert "Hostname(s)    : Unknown" in missing

    empty = print_ip(capsys, reports=[], hostnames=[])
    assert "Top categories : -" in empty
    assert "Hostname(s)    : -" in empty
    assert "Recent Reports" not in empty


def test_report_with_missing_fields_shows_unknown(capsys):
    blank = abuse_report(
        reported_at=None, reporter_country=None, categories=[], comment=None
    )
    out = print_ip(capsys, reports=[blank])
    assert "Unknown Unknown -" in out
    assert "None" not in out


def test_comment_cannot_send_escape_codes_or_fake_lines(capsys):
    comment = "\x1b[2Jbad\r\nMalicious     : 0 / 92\u202e"
    out = print_ip(capsys, reports=[abuse_report(comment=comment)])
    assert "\x1b" not in out
    assert "\u202e" not in out
    assert "    [2Jbad Malicious : 0 / 92\n" in out


def test_long_comment_is_shortened(capsys):
    out = print_ip(capsys, reports=[abuse_report(comment="x" * 500)])
    assert "    " + "x" * 87 + "...\n" in out


def test_comment_the_output_cannot_encode_does_not_crash(monkeypatch):
    # Redirected output on Windows is often cp1252, which has no Chinese characters.
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
    monkeypatch.setattr(report.sys, "stdout", stream)
    assert clean_text("scan \u626b\u63cf") == "scan ??"
