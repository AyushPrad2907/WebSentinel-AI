"""
utils.py
========

Purpose
-------
This module provides small, reusable helper functions used across the
WebSentinel AI project. Centralizing these utilities avoids code duplication
and keeps other modules focused on their core responsibilities.

Architecture
------------
This is a "leaf" module: it has no dependencies on other project modules,
which avoids circular imports. It exposes:

- `setup_logger`: configures a consistent logger for the whole application.
- `is_valid_url`: validates that a string is a well-formed http/https URL.
- `get_timestamp`: returns a formatted timestamp string for reports.
- `same_domain`: checks whether two URLs belong to the same registrable domain.
"""

import logging
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse


class Colors:
    """
    ANSI escape codes for colorizing terminal output.

    Notes
    -----
    These codes work on most modern terminals (Linux, macOS, and Windows 10+
    with ANSI support enabled). `RESET` must be appended after colored text
    to restore the default terminal color. `colorize()` below is provided
    as a convenience wrapper that also gracefully disables color when output
    is not a TTY (e.g., when redirected to a file), so logs/pipes stay clean.
    """

    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"
    WHITE = "\033[37m"

    BRIGHT_RED = "\033[91m"
    BRIGHT_GREEN = "\033[92m"
    BRIGHT_YELLOW = "\033[93m"
    BRIGHT_BLUE = "\033[94m"
    BRIGHT_MAGENTA = "\033[95m"
    BRIGHT_CYAN = "\033[96m"


# Maps severity strings (as used by Finding.severity and ScoreResult.severity)
# to ANSI color codes, used by `colorize_severity()` for consistent coloring
# across the console summary.
_SEVERITY_COLORS: dict[str, str] = {
    "critical": Colors.BRIGHT_RED,
    "high": Colors.RED,
    "medium": Colors.YELLOW,
    "low": Colors.BLUE,
    "info": Colors.GREEN,
    # Score-level severities (from score.py)
    "excellent": Colors.BRIGHT_GREEN,
    "good": Colors.GREEN,
    "fair": Colors.YELLOW,
    "poor": Colors.RED,
}


def supports_color() -> bool:
    """
    Determine whether the current stdout stream supports ANSI color codes.

    Returns
    -------
    bool
        True if stdout is a TTY (interactive terminal), False otherwise
        (e.g., output is piped or redirected to a file). This prevents
        raw escape codes from cluttering log files or piped output.
    """
    return sys.stdout.isatty()


def colorize(text: str, color: str, bold: bool = False) -> str:
    """
    Wrap text in ANSI color codes, if the terminal supports it.

    Parameters
    ----------
    text : str
        The text to colorize.
    color : str
        An ANSI color code, typically one of the `Colors` class attributes.
    bold : bool, optional
        If True, also apply bold formatting (default: False).

    Returns
    -------
    str
        The text wrapped in ANSI codes, or the original text unchanged if
        the terminal does not support color (`supports_color()` is False).
    """
    if not supports_color():
        return text

    prefix = (Colors.BOLD if bold else "") + color
    return f"{prefix}{text}{Colors.RESET}"


def colorize_severity(text: str, severity: str, bold: bool = False) -> str:
    """
    Colorize text based on a severity level string.

    Parameters
    ----------
    text : str
        The text to colorize (e.g., "HIGH", "Poor", a finding title).
    severity : str
        A severity string such as "critical", "high", "medium", "low",
        "info", "excellent", "good", "fair", or "poor". Case-insensitive.
    bold : bool, optional
        If True, also apply bold formatting (default: False).

    Returns
    -------
    str
        The colorized text, or the original text unchanged if the severity
        is unrecognized or the terminal does not support color.
    """
    color = _SEVERITY_COLORS.get(severity.lower())
    if color is None:
        return text
    return colorize(text, color, bold=bold)


class _ColoredFormatter(logging.Formatter):
    """
    A logging.Formatter subclass that colorizes the log level name.

    The timestamp, logger name, and message remain uncolored (dim/default)
    so the colored level name stands out, making it easy to spot WARNING
    and ERROR lines at a glance during a scan. Falls back to plain text
    automatically when stdout is not a TTY (via `colorize_severity`'s
    underlying `supports_color()` check).
    """

    # Map standard logging level names to our severity color keys.
    _LEVEL_TO_SEVERITY = {
        "DEBUG": "info",
        "INFO": "info",
        "WARNING": "medium",
        "ERROR": "high",
        "CRITICAL": "critical",
    }

    def format(self, record: logging.LogRecord) -> str:
        original_levelname = record.levelname
        severity = self._LEVEL_TO_SEVERITY.get(original_levelname, "info")

        # Pad before colorizing so ANSI codes don't affect alignment width.
        padded_levelname = f"{original_levelname:<8}"
        record.levelname = colorize_severity(padded_levelname, severity, bold=True)

        try:
            return super().format(record)
        finally:
            # Restore the original levelname so other handlers/formatters
            # (e.g., if added later) see the unmodified value.
            record.levelname = original_levelname


def setup_logger(name: str = "websentinel", level: int = logging.INFO) -> logging.Logger:
    """
    Create and configure a logger instance.

    Parameters
    ----------
    name : str
        The name of the logger (usually the module name).
    level : int
        The logging level (e.g., logging.INFO, logging.DEBUG).

    Returns
    -------
    logging.Logger
        A configured logger that writes to the console with a consistent
        timestamped format.

    Notes
    -----
    We check `if not logger.handlers` to avoid attaching duplicate handlers
    if this function is called multiple times (which would cause repeated
    log lines).
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)

    if not logger.handlers:
        # Create a console handler that prints to stdout/stderr.
        handler = logging.StreamHandler()
        handler.setLevel(level)

        # Define a consistent log message format: time, level, module, message.
        # Note: levelname padding is handled inside _ColoredFormatter itself
        # (so ANSI codes don't throw off alignment), so we use %(levelname)s
        # without a width specifier here.
        formatter = _ColoredFormatter(
            fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)

        logger.addHandler(handler)

    return logger


def is_valid_url(url: str) -> bool:
    """
    Validate that the provided string is a well-formed HTTP/HTTPS URL.

    Parameters
    ----------
    url : str
        The URL string to validate.

    Returns
    -------
    bool
        True if the URL has a valid scheme (http/https) and a network
        location (domain), False otherwise.

    Examples
    --------
    >>> is_valid_url("https://example.com")
    True
    >>> is_valid_url("not-a-url")
    False
    """
    try:
        # Parse the URL into its components: scheme, netloc, path, etc.
        parsed = urlparse(url)

        # A valid URL for our purposes must have:
        #  - a scheme of "http" or "https"
        #  - a non-empty network location (the domain/host)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except (ValueError, AttributeError):
        # If urlparse raises due to malformed input, the URL is invalid.
        return False


def get_timestamp() -> str:
    """
    Generate a human-readable UTC timestamp string for use in reports.

    Returns
    -------
    str
        A timestamp formatted as "YYYY-MM-DD HH:MM:SS UTC".
    """
    # Use timezone-aware UTC time to avoid ambiguity across systems.
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%d %H:%M:%S UTC")


def same_domain(url_a: str, url_b: str) -> bool:
    """
    Determine whether two URLs share the same network location (domain + port).

    Parameters
    ----------
    url_a : str
        The first URL.
    url_b : str
        The second URL.

    Returns
    -------
    bool
        True if both URLs have the same `netloc` (e.g., "example.com"),
        False otherwise. Comparison is case-insensitive.

    Notes
    -----
    This is intentionally simple: it compares `netloc` directly rather than
    attempting full eTLD+1 / public-suffix-list parsing, which would require
    an extra dependency. For most scanning purposes (staying within a single
    host), comparing `netloc` is sufficient.
    """
    try:
        domain_a = urlparse(url_a).netloc.lower()
        domain_b = urlparse(url_b).netloc.lower()
        return domain_a == domain_b and domain_a != ""
    except (ValueError, AttributeError):
        return False