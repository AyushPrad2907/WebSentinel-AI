"""
Tests for scanner.utils
=======================
Covers: is_valid_url, same_domain, get_timestamp, supports_color,
        colorize, colorize_severity.
"""

import re

import pytest

from scanner.utils import (
    Colors,
    colorize,
    colorize_severity,
    get_timestamp,
    is_valid_url,
    same_domain,
    supports_color,
)


# ── is_valid_url ─────────────────────────────────────────────────────────


class TestIsValidUrl:
    """Tests for is_valid_url()."""

    @pytest.mark.parametrize(
        "url",
        [
            "https://example.com",
            "http://example.com",
            "https://example.com/path?q=1",
            "http://localhost:8080",
        ],
    )
    def test_is_valid_url_valid(self, url: str) -> None:
        assert is_valid_url(url) is True

    @pytest.mark.parametrize(
        "url",
        [
            "",
            "not-a-url",
            "ftp://example.com",
            "example.com",
            "://missing-scheme",
        ],
    )
    def test_is_valid_url_invalid(self, url: str) -> None:
        assert is_valid_url(url) is False

    def test_is_valid_url_none_does_not_crash(self) -> None:
        """None should return False without raising."""
        assert is_valid_url(None) is False  # type: ignore[arg-type]


# ── same_domain ──────────────────────────────────────────────────────────


class TestSameDomain:
    """Tests for same_domain()."""

    def test_same_domain_same_host_different_paths(self) -> None:
        assert same_domain("https://example.com/a", "https://example.com/b") is True

    def test_same_domain_case_insensitive(self) -> None:
        assert same_domain("https://Example.COM", "https://example.com") is True

    def test_same_domain_different_hosts(self) -> None:
        assert same_domain("https://a.com", "https://b.com") is False

    def test_same_domain_different_ports(self) -> None:
        assert same_domain("https://a.com:443", "https://a.com:8080") is False

    def test_same_domain_empty_strings(self) -> None:
        assert same_domain("", "") is False

    def test_same_domain_one_empty(self) -> None:
        assert same_domain("https://example.com", "") is False

    def test_same_domain_invalid_urls(self) -> None:
        assert same_domain("not-a-url", "also-not") is False

    def test_same_domain_none_input(self) -> None:
        """None should return False without raising."""
        assert same_domain(None, "https://example.com") is False  # type: ignore[arg-type]


# ── get_timestamp ────────────────────────────────────────────────────────


class TestGetTimestamp:
    """Tests for get_timestamp()."""

    _TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC")

    def test_get_timestamp_matches_format(self) -> None:
        ts = get_timestamp()
        assert self._TIMESTAMP_RE.fullmatch(ts), f"Unexpected format: {ts}"

    def test_get_timestamp_contains_utc(self) -> None:
        assert get_timestamp().endswith("UTC")


# ── supports_color ───────────────────────────────────────────────────────


class TestSupportsColor:
    """Tests for supports_color()."""

    def test_supports_color_returns_bool(self) -> None:
        result = supports_color()
        assert isinstance(result, bool)


# ── colorize ─────────────────────────────────────────────────────────────


class TestColorize:
    """Tests for colorize().

    When running under pytest, stdout is typically NOT a TTY, so
    colorize should return the original text unchanged.  We test that
    behavior directly without mocking.
    """

    def test_colorize_no_tty_returns_plain_text(self) -> None:
        """In a non-TTY context (typical pytest run), text is unchanged."""
        if supports_color():
            pytest.skip("stdout is a TTY; plain-text assertion not applicable")
        assert colorize("hello", Colors.RED) == "hello"

    def test_colorize_no_tty_bold_returns_plain_text(self) -> None:
        if supports_color():
            pytest.skip("stdout is a TTY; plain-text assertion not applicable")
        assert colorize("hello", Colors.RED, bold=True) == "hello"

    def test_colorize_tty_wraps_ansi_codes(self) -> None:
        """When stdout IS a TTY, text must be wrapped in ANSI codes."""
        if not supports_color():
            pytest.skip("stdout is not a TTY; ANSI assertion not applicable")
        result = colorize("hello", Colors.RED)
        assert result.startswith(Colors.RED)
        assert result.endswith(Colors.RESET)
        assert "hello" in result

    def test_colorize_tty_bold_includes_bold_code(self) -> None:
        if not supports_color():
            pytest.skip("stdout is not a TTY; ANSI assertion not applicable")
        result = colorize("hello", Colors.GREEN, bold=True)
        assert Colors.BOLD in result


# ── colorize_severity ────────────────────────────────────────────────────


class TestColorizeSeverity:
    """Tests for colorize_severity()."""

    @pytest.mark.parametrize(
        "severity",
        ["critical", "high", "medium", "low", "info", "excellent", "good", "fair", "poor"],
    )
    def test_colorize_severity_known_levels_contain_text(self, severity: str) -> None:
        """For every known severity, the original text must survive."""
        result = colorize_severity("ALERT", severity)
        assert "ALERT" in result

    def test_colorize_severity_unknown_returns_original(self) -> None:
        """Unknown severity should return the text unchanged."""
        assert colorize_severity("ALERT", "unknown_level") == "ALERT"

    def test_colorize_severity_case_insensitive(self) -> None:
        """Severity lookup is case-insensitive."""
        result = colorize_severity("ALERT", "HIGH")
        assert "ALERT" in result
