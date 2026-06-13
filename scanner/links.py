"""
links.py
========

Purpose
-------
This module is responsible for extracting and categorizing hyperlinks from
an HTML page. Given the page's HTML content and its source URL, it parses
all `<a href="...">` tags and sorts them into four categories:

- internal: links that point to the same domain as the source page
- external: links that point to a different domain
- mail: `mailto:` links
- fragment: in-page anchors (e.g., "#section1") or empty/self-referential links

Architecture
------------
This module exposes a single dataclass (`LinkExtractionResult`) to hold the
categorized results, and a single function (`extract_links`) that performs
the extraction. It depends only on BeautifulSoup for HTML parsing and
`urllib.parse` / `utils` for URL handling, keeping it lightweight and
independently testable.

The `crawler.py` module uses this function to discover new pages to visit,
while `report.py` may use the categorized data to display link statistics.
"""

from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from scanner.utils import same_domain, setup_logger

logger = setup_logger(__name__)


@dataclass
class LinkExtractionResult:
    """
    Structured container for categorized links found on a page.

    Attributes
    ----------
    internal : list[str]
        Absolute URLs pointing to pages on the same domain as the source page.
    external : list[str]
        Absolute URLs pointing to pages on a different domain.
    mail : list[str]
        `mailto:` links found on the page (e.g., "mailto:admin@example.com").
    fragment : list[str]
        In-page anchors (e.g., "#top") or links that resolve to the same
        page with only a fragment difference.
    """

    internal: list = field(default_factory=list)
    external: list = field(default_factory=list)
    mail: list = field(default_factory=list)
    fragment: list = field(default_factory=list)


def extract_links(html: str, source_url: str) -> LinkExtractionResult:
    """
    Parse HTML and categorize all hyperlinks found within it.

    Parameters
    ----------
    html : str
        The raw HTML content of the page.
    source_url : str
        The absolute URL of the page being parsed. Used to resolve relative
        links into absolute URLs and to determine "internal" vs "external".

    Returns
    -------
    LinkExtractionResult
        A dataclass instance containing categorized lists of links.

    Notes
    -----
    - Relative URLs (e.g., "/about") are converted to absolute URLs using
      `urljoin` with the `source_url` as the base.
    - Duplicate links within the same category are removed while preserving
      order, using a dict-based deduplication trick.
    - Links with unsupported schemes (e.g., "javascript:", "tel:") are
      ignored, since they do not represent crawlable web pages.
    """
    result = LinkExtractionResult()

    # Parse the HTML using BeautifulSoup's built-in parser.
    soup = BeautifulSoup(html, "html.parser")

    # Find every anchor tag that has an 'href' attribute.
    anchors = soup.find_all("a", href=True)

    for anchor in anchors:
        href = anchor["href"].strip()

        # Skip empty hrefs (e.g., href="").
        if not href:
            continue

        # Categorize mailto links separately.
        if href.lower().startswith("mailto:"):
            result.mail.append(href)
            continue

        # Skip non-navigational schemes that cannot be crawled.
        if href.lower().startswith(("javascript:", "tel:", "data:")):
            continue

        # Pure fragment links (e.g., "#section") stay on the same page.
        if href.startswith("#"):
            result.fragment.append(href)
            continue

        # Resolve relative URLs (e.g., "/contact") into absolute URLs
        # using the current page's URL as the base.
        absolute_url = urljoin(source_url, href)

        # Strip the fragment portion (everything after '#') for comparison,
        # since "/page#section1" and "/page#section2" are effectively the
        # same crawlable resource.
        parsed = urlparse(absolute_url)
        clean_url = parsed._replace(fragment="").geturl()

        # If, after removing the fragment, the URL matches the source page
        # exactly, treat it as a fragment/self-link rather than a new page.
        if clean_url.rstrip("/") == source_url.rstrip("/") and parsed.fragment:
            result.fragment.append(absolute_url)
            continue

        # Categorize based on whether the link stays on the same domain.
        if same_domain(clean_url, source_url):
            result.internal.append(clean_url)
        else:
            result.external.append(clean_url)

    # Deduplicate each list while preserving the original order.
    # dict.fromkeys() removes duplicates because dict keys are unique,
    # and dicts preserve insertion order in Python 3.7+.
    result.internal = list(dict.fromkeys(result.internal))
    result.external = list(dict.fromkeys(result.external))
    result.mail = list(dict.fromkeys(result.mail))
    result.fragment = list(dict.fromkeys(result.fragment))

    logger.debug(
        "Extracted links from %s: internal=%d, external=%d, mail=%d, fragment=%d",
        source_url,
        len(result.internal),
        len(result.external),
        len(result.mail),
        len(result.fragment),
    )

    return result