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
from datetime import datetime, timezone
from urllib.parse import urlparse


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
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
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