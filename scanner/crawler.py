"""
crawler.py
==========

Purpose
-------
This module implements the core website crawler for WebSentinel AI. It is
responsible for discovering pages on a target website using a breadth-first
search (BFS) strategy, while respecting limits on crawl depth and the total
number of pages visited.

IMPORTANT: This tool is intended ONLY for scanning websites that the user
owns or has explicit authorization to test. The crawler does not perform
any exploitation - it only fetches pages and extracts links/forms for
defensive security analysis.

Architecture
------------
The `WebsiteCrawler` class encapsulates all crawling state and behavior:

- It maintains a queue of (url, depth) pairs to visit (BFS via collections.deque).
- It maintains a `visited` set to avoid re-crawling the same normalized URL.
- For each page, it fetches the HTML, records the HTTP response (for later
  header analysis), extracts links via `links.extract_links`, and enqueues
  new internal links that pass the `should_visit` checks.
- The result of `crawl()` is a list of `PageResult` dataclass instances,
  each containing the URL, HTTP response object, and HTML content - ready
  to be consumed by `forms.py` and `headers.py`.

This module depends on `links.py` for link extraction and `utils.py` for
URL validation and logging, but has no dependency on `forms.py`,
`headers.py`, `score.py`, or `report.py` - keeping the dependency graph
acyclic and easy to reason about.
"""

from collections import deque
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urldefrag, urlparse, urlunparse

import requests

from scanner.links import extract_links
from scanner.utils import is_valid_url, same_domain, setup_logger

logger = setup_logger(__name__)


@dataclass
class PageResult:
    """
    Represents the result of successfully fetching a single page.

    Attributes
    ----------
    url : str
        The normalized URL of the fetched page.
    status_code : int
        The HTTP status code returned by the server.
    headers : dict
        A dictionary of HTTP response headers (case-insensitive keys,
        as provided by `requests`).
    html : str
        The raw HTML content of the page (empty string for non-HTML
        responses).
    depth : int
        The crawl depth at which this page was discovered (0 = the
        starting/seed URL).
    """

    url: str
    status_code: int
    headers: dict
    html: str
    depth: int


class WebsiteCrawler:
    """
    A breadth-first website crawler restricted to a single domain.

    This class crawls a target website starting from a seed URL, discovering
    internal pages up to a configured maximum depth and maximum page count.
    It is designed for defensive security scanning of sites the user is
    authorized to test - it performs simple GET requests only and does not
    submit forms or attempt any exploitation.

    Attributes
    ----------
    start_url : str
        The normalized seed URL where crawling begins.
    max_depth : int
        The maximum link-depth to crawl from the seed URL (inclusive).
    max_pages : int
        The maximum total number of pages to fetch.
    timeout : int
        The per-request timeout, in seconds, for HTTP requests.
    user_agent : str
        The User-Agent string sent with each HTTP request. Identifies the
        scanner transparently to the target server's logs.
    visited : set[str]
        The set of normalized URLs that have already been fetched or
        scheduled, used to avoid duplicate work.
    session : requests.Session
        A reusable HTTP session for connection pooling and shared headers.
    """

    def __init__(
        self,
        start_url: str,
        max_depth: int = 2,
        max_pages: int = 50,
        timeout: int = 10,
        user_agent: str = "WebSentinelAI/1.0 (Authorized Security Scan)",
    ) -> None:
        """
        Initialize the crawler with scan boundaries and configuration.

        Parameters
        ----------
        start_url : str
            The seed URL to begin crawling from. Must be a valid http/https URL.
        max_depth : int, optional
            Maximum depth of links to follow from the seed URL (default: 2).
            Depth 0 is the seed page itself; depth 1 is pages linked directly
            from the seed; and so on.
        max_pages : int, optional
            Maximum number of pages to fetch in total (default: 50). This
            acts as a hard safety limit to prevent runaway crawls on large sites.
        timeout : int, optional
            HTTP request timeout in seconds (default: 10).
        user_agent : str, optional
            User-Agent header to send with requests, identifying this tool
            as an authorized security scanner.

        Raises
        ------
        ValueError
            If `start_url` is not a valid http/https URL.
        """
        if not is_valid_url(start_url):
            raise ValueError(f"Invalid start URL provided to crawler: {start_url!r}")

        self.start_url: str = self.normalize_url(start_url)
        self.max_depth: int = max_depth
        self.max_pages: int = max_pages
        self.timeout: int = timeout
        self.user_agent: str = user_agent

        # Tracks normalized URLs that have been visited or queued, to
        # prevent duplicate crawling.
        self.visited: set[str] = set()

        # A persistent session reuses TCP connections and lets us set
        # default headers once for all requests.
        self.session: requests.Session = requests.Session()
        self.session.headers.update({"User-Agent": self.user_agent})

    def normalize_url(self, url: str) -> str:
        """
        Normalize a URL for consistent comparison and deduplication.

        Normalization steps:
        1. Strip any URL fragment (the part after '#'), since fragments do
           not represent distinct server-side resources.
        2. Remove a trailing slash from the path, except for the root path
           "/", so that "https://example.com/about" and
           "https://example.com/about/" are treated as the same page.
        3. Lowercase the scheme and network location (host), since these
           are case-insensitive per the URL spec, while leaving the path
           and query string untouched (paths can be case-sensitive on
           some servers).

        Parameters
        ----------
        url : str
            The URL to normalize.

        Returns
        -------
        str
            The normalized URL string.
        """
        # Remove the fragment portion entirely.
        url_without_fragment, _ = urldefrag(url)

        parsed = urlparse(url_without_fragment)

        # Lowercase scheme and host (netloc); leave path/query as-is.
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc.lower()

        # Remove a trailing slash from the path unless the path is just "/".
        path = parsed.path
        if path.endswith("/") and path != "/":
            path = path.rstrip("/")

        normalized = urlunparse((scheme, netloc, path, parsed.params, parsed.query, ""))
        return normalized

    def should_visit(self, url: str, depth: int) -> bool:
        """
        Determine whether a discovered URL should be added to the crawl queue.

        Parameters
        ----------
        url : str
            The (already normalized) candidate URL.
        depth : int
            The depth at which this URL was discovered.

        Returns
        -------
        bool
            True if the URL should be queued for crawling, False otherwise.

        Decision criteria
        -----------------
        A URL is eligible for visiting if ALL of the following hold:
        - It is a valid http/https URL.
        - It belongs to the same domain as the crawl's starting URL
          (the crawler stays within the authorized target site).
        - It has not already been visited or queued.
        - Its depth does not exceed `self.max_depth`.
        - The total number of visited pages has not reached `self.max_pages`.
        - It does not point to a common non-HTML resource (based on file
          extension), to avoid wasting requests on images, stylesheets, etc.
        """
        if not is_valid_url(url):
            return False

        if not same_domain(url, self.start_url):
            return False

        if url in self.visited:
            return False

        if depth > self.max_depth:
            return False

        if len(self.visited) >= self.max_pages:
            return False

        # Skip common static asset extensions that are not HTML pages.
        non_html_extensions = (
            ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
            ".css", ".js", ".pdf", ".zip", ".rar", ".gz", ".tar",
            ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".eot",
        )
        path = urlparse(url).path.lower()
        if path.endswith(non_html_extensions):
            return False

        return True

    def get_links(self, html: str, page_url: str):
        """
        Extract categorized links from a page's HTML.

        This is a thin wrapper around `links.extract_links`, kept as a
        method so that `crawl()` can be tested or overridden in isolation
        (e.g., for mocking in unit tests).

        Parameters
        ----------
        html : str
            The HTML content of the page.
        page_url : str
            The absolute URL of the page (used to resolve relative links).

        Returns
        -------
        LinkExtractionResult
            Categorized links (internal, external, mail, fragment).
        """
        return extract_links(html, page_url)

    def _fetch(self, url: str) -> Optional[requests.Response]:
        """
        Perform an HTTP GET request for a single URL, handling errors gracefully.

        Parameters
        ----------
        url : str
            The URL to fetch.

        Returns
        -------
        Optional[requests.Response]
            The HTTP response object if the request succeeded, or None if
            a network-level error occurred (timeout, connection error, etc.).
            Note that HTTP error status codes (4xx/5xx) still return a
            response object - only transport-level failures return None.
        """
        try:
            # `allow_redirects=True` (the default) follows redirects so that
            # we analyze the final destination page.
            response = self.session.get(url, timeout=self.timeout)
            return response
        except requests.exceptions.RequestException as exc:
            # Catches connection errors, timeouts, invalid schemes, etc.
            logger.warning("Failed to fetch %s: %s", url, exc)
            return None

    def crawl(self) -> list[PageResult]:
        """
        Execute a breadth-first crawl of the target website.

        Returns
        -------
        list[PageResult]
            A list of `PageResult` objects, one for each successfully
            fetched page, in the order they were visited (BFS order).

        Algorithm
        ---------
        1. Initialize a queue with the seed URL at depth 0.
        2. While the queue is non-empty and the page limit has not been
           reached:
           a. Pop the next (url, depth) pair.
           b. Skip it if already visited (can happen due to concurrent
              enqueuing from multiple parent pages).
           c. Fetch the page via HTTP GET.
           d. Record a `PageResult` for successful responses.
           e. If the response is HTML, extract internal links and enqueue
              any that pass `should_visit()` at depth + 1.
        3. Return the collected `PageResult` list.
        """
        # The queue holds (url, depth) tuples. Using deque gives O(1)
        # appends/pops from both ends, with popleft() providing BFS order.
        queue: deque[tuple[str, int]] = deque()
        queue.append((self.start_url, 0))
        self.visited.add(self.start_url)

        results: list[PageResult] = []

        while queue and len(results) < self.max_pages:
            url, depth = queue.popleft()

            logger.info("Crawling (depth=%d): %s", depth, url)

            response = self._fetch(url)
            if response is None:
                # Network-level failure - skip this URL entirely.
                continue

            # Determine if the response body is HTML so we know whether to
            # parse it for links/forms.
            content_type = response.headers.get("Content-Type", "")
            is_html = "text/html" in content_type.lower()
            html_content = response.text if is_html else ""

            page_result = PageResult(
                url=url,
                status_code=response.status_code,
                headers=dict(response.headers),
                html=html_content,
                depth=depth,
            )
            results.append(page_result)

            # Only attempt to discover further links if this page is HTML
            # and we haven't exceeded the configured maximum crawl depth.
            if is_html and depth < self.max_depth:
                link_data = self.get_links(html_content, url)

                for internal_link in link_data.internal:
                    normalized = self.normalize_url(internal_link)

                    if self.should_visit(normalized, depth + 1):
                        self.visited.add(normalized)
                        queue.append((normalized, depth + 1))

        logger.info("Crawl complete. %d pages visited.", len(results))
        return results