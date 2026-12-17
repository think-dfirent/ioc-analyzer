import time
from collections.abc import Callable
from functools import partial
from typing import Any

import requests

from ioc_analyzer.clients.errors import (
    ProviderError,
    ProviderRateLimitedError,
    ProviderTransientError,
    ProviderUnavailableError,
)
from ioc_analyzer.clients.retry import call_with_retries

BASE_URL = "https://api.abuseipdb.com/api/v2/check"
DEFAULT_TIMEOUT_SECONDS = 10
DEFAULT_MAX_AGE_DAYS = 90

# The API sends category IDs only; names are from https://www.abuseipdb.com/categories
CATEGORY_NAMES = {
    1: "DNS Compromise",
    2: "DNS Poisoning",
    3: "Fraud Orders",
    4: "DDoS Attack",
    5: "FTP Brute-Force",
    6: "Ping of Death",
    7: "Phishing",
    8: "Fraud VoIP",
    9: "Open Proxy",
    10: "Web Spam",
    11: "Email Spam",
    12: "Blog Spam",
    13: "VPN IP",
    14: "Port Scan",
    15: "Hacking",
    16: "SQL Injection",
    17: "Spoofing",
    18: "Brute-Force",
    19: "Bad Web Bot",
    20: "Exploited Host",
    21: "Web App Attack",
    22: "SSH",
    23: "IoT Targeted",
}


def parse_reports(reports: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """User reports, newest first. None means AbuseIPDB sent no report list at all."""
    if reports is None:
        return None
    parsed = [
        {
            "reported_at": report.get("reportedAt"),
            "reporter_country": report.get("reporterCountryCode"),
            "categories": [
                CATEGORY_NAMES.get(number, f"Category {number}")
                for number in report.get("categories") or []
            ],
            "comment": report.get("comment"),
        }
        for report in reports
    ]
    # The API docs promise no order, so sort here (ISO timestamps sort as text).
    return sorted(parsed, key=lambda r: r["reported_at"] or "", reverse=True)


def parse_abuse(data: dict[str, Any]) -> dict[str, Any]:
    """Turn "data" object to a flat dict"""
    result = {
        "artifact": data.get("ipAddress"),
        "source": "AbuseIPDB",
        "abuse_confidence": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "distinct_reporters": data.get("numDistinctUsers"),
        "last_reported_at": data.get("lastReportedAt"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "usage_type": data.get("usageType"),
        "domain": data.get("domain"),
        "hostnames": data.get("hostnames"),
        "is_tor": data.get("isTor"),
        "reports": parse_reports(data.get("reports")),
    }
    return result


def _error_detail(payload: dict[str, Any]) -> str:
    errors = payload.get("errors") or []
    if errors and isinstance(errors[0], dict):
        return errors[0].get("detail") or "no error detail given"
    return "no data and no error details in response"


class AbuseIPDBClient:
    def __init__(
        self,
        api_key: str | None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_age_days: int = DEFAULT_MAX_AGE_DAYS,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        if not api_key:
            raise ValueError("AbuseIPDB API key is missing (set ABUSEIPDB_API)")
        if not 1 <= max_age_days <= 365:
            raise ValueError(
                f"max_age_days must be between 1 and 365, got {max_age_days}"
            )
        self._api_key = api_key
        self._timeout = timeout
        self._max_age_days = max_age_days
        self._sleep = time.sleep if sleep is None else sleep

    def lookup(self, artifact: str) -> dict[str, Any]:
        payload = call_with_retries(partial(self._fetch, artifact), sleep=self._sleep)
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ProviderError(f"AbuseIPDB returned no data {_error_detail(payload)}")
        return parse_abuse(data)

    def _fetch(self, artifact: str) -> dict[str, Any]:
        headers = {"Key": self._api_key, "Accept": "application/json"}
        params = {
            "ipAddress": artifact,
            "maxAgeInDays": self._max_age_days,
            "verbose": "",  # a flag without a value: include the user reports
        }
        try:
            response = requests.get(
                BASE_URL, headers=headers, params=params, timeout=self._timeout
            )
        except (requests.ConnectionError, requests.Timeout) as exc:
            raise ProviderTransientError(f"AbuseIPDB unreachable: {exc}") from exc
        except requests.RequestException as exc:
            raise ProviderError(f"AbuseIPDB request failed: {exc}") from exc
        status = response.status_code
        if status == 401:
            raise ProviderUnavailableError(f"AbuseIPDB rejected the API key {status}")
        if status == 429:
            raise ProviderRateLimitedError(f"AbuseIPDB rate limit hit ({status})")
        if status >= 500:
            raise ProviderTransientError(f"AbuseIPDB returned HTTP {status}")
        if not response.ok:
            raise ProviderError(f"AbuseIPDB returned HTTP {status}")

        try:
            payload = response.json()
        except ValueError as exc:
            raise ProviderError(
                f"AbuseIPDB returned a response that is not JSON: {exc}"
            ) from exc
        if not isinstance(payload, dict):
            raise ProviderError("AbuseIPDB returned JSON with an unexpected shape")
        return payload
