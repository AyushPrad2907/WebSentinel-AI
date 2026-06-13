"""
headers.py
==========

Purpose
-------
This module analyzes HTTP response headers and connection details for a
single page, checking for the presence and configuration of important
security-related headers. It returns structured findings, each with a
severity rating and a remediation recommendation, suitable for inclusion
in the final HTML report and for input into the scoring engine (`score.py`).

Security headers checked
-------------------------
- Content-Security-Policy (CSP)
- Strict-Transport-Security (HSTS)
- X-Frame-Options (XFO)
- X-Content-Type-Options (XCTO)
- Referrer-Policy
- Permissions-Policy
- HTTPS usage (scheme of the URL)
- Server header presence (information disclosure)

Architecture
------------
The module exposes:

- `Finding`: a dataclass representing a single security observation
  (header name, status, severity, description, recommendation).
- `HeaderAnalyzer`: a class with a single primary method, `analyze(url, headers)`,
  that inspects the headers dict and URL scheme, returning a list of `Finding`
  objects.

This module has no dependency on other scanner modules besides `utils.py`
for logging, keeping it independently testable. `app.py` calls
`HeaderAnalyzer.analyze()` for each crawled page (typically the seed page,
since security headers are usually configured site-wide, though it can be
run per-page if desired).
"""

from dataclasses import dataclass
from urllib.parse import urlparse

from scanner.utils import setup_logger

logger = setup_logger(__name__)


@dataclass
class Finding:
    """
    Represents a single security observation about a page's configuration.

    Attributes
    ----------
    check_id : str
        A short, machine-readable identifier for this check (e.g.,
        "csp", "hsts", "xfo"). Used by `score.py` to look up the
        configured point deduction for this finding.
    title : str
        A human-readable title for the finding (e.g., "Missing
        Content-Security-Policy header").
    passed : bool
        True if the check passed (the security control is present/correct),
        False if it failed (the control is missing or misconfigured).
    severity : str
        The severity level if the check failed: "info", "low", "medium",
        "high", or "critical". For passed checks, this is set to "info".
    description : str
        A plain-language explanation of what was checked and what was found.
    recommendation : str
        Actionable guidance for remediating the issue (empty string if the
        check passed).
    """

    check_id: str
    title: str
    passed: bool
    severity: str
    description: str
    recommendation: str = ""


class HeaderAnalyzer:
    """
    Analyzes HTTP response headers and connection security for a page.

    This class performs purely passive analysis of headers that were
    already retrieved by the crawler - it makes no additional network
    requests of its own.
    """

    def analyze(self, url: str, headers: dict) -> list:
        """
        Inspect a page's URL and HTTP response headers for security issues.

        Parameters
        ----------
        url : str
            The absolute URL of the page (used to check the scheme for
            HTTPS usage).
        headers : dict
            The HTTP response headers, as returned by `requests`
            (case-insensitive lookups are handled by normalizing keys).

        Returns
        -------
        list[Finding]
            A list of `Finding` objects covering each security check.
            The list always contains one entry per check, whether it
            passed or failed, so the report can show a complete picture.
        """
        # Normalize header keys to lowercase for case-insensitive lookups,
        # since HTTP header names are case-insensitive but `requests`
        # preserves the casing the server sent.
        normalized_headers = {k.lower(): v for k, v in headers.items()}

        findings: list[Finding] = []

        findings.append(self._check_https(url))
        findings.append(self._check_csp(normalized_headers))
        findings.append(self._check_hsts(url, normalized_headers))
        findings.append(self._check_xfo(normalized_headers))
        findings.append(self._check_xcto(normalized_headers))
        findings.append(self._check_referrer_policy(normalized_headers))
        findings.append(self._check_permissions_policy(normalized_headers))
        findings.append(self._check_server_header(normalized_headers))

        return findings

    def _check_https(self, url: str) -> Finding:
        """
        Check whether the page is served over HTTPS.

        Parameters
        ----------
        url : str
            The page's absolute URL.

        Returns
        -------
        Finding
            A finding indicating whether HTTPS is used. Serving content
            over plain HTTP exposes all traffic (including form submissions)
            to interception and tampering.
        """
        scheme = urlparse(url).scheme.lower()
        is_https = scheme == "https"

        if is_https:
            return Finding(
                check_id="https",
                title="HTTPS in use",
                passed=True,
                severity="info",
                description="The page is served over HTTPS, encrypting traffic in transit.",
            )

        return Finding(
            check_id="https",
            title="Site not served over HTTPS",
            passed=False,
            severity="critical",
            description=(
                "The page was accessed over plain HTTP. All data exchanged with "
                "this page, including form submissions and cookies, can be "
                "intercepted or modified by an attacker on the network path."
            ),
            recommendation=(
                "Configure the web server to serve all traffic over HTTPS using a "
                "valid TLS certificate, and redirect all HTTP requests to HTTPS."
            ),
        )

    def _check_csp(self, headers: dict) -> Finding:
        """
        Check for the presence of a Content-Security-Policy header.

        Parameters
        ----------
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether a CSP is configured. CSP helps
            mitigate cross-site scripting (XSS) and data injection attacks
            by restricting which sources of content the browser may load.
        """
        csp = headers.get("content-security-policy")

        if csp:
            return Finding(
                check_id="csp",
                title="Content-Security-Policy header present",
                passed=True,
                severity="info",
                description=f"CSP header found: {csp}",
            )

        return Finding(
            check_id="csp",
            title="Missing Content-Security-Policy header",
            passed=False,
            severity="high",
            description=(
                "No Content-Security-Policy header was found. CSP is a key "
                "defense against cross-site scripting (XSS) and data "
                "injection attacks, as it restricts the sources from which "
                "scripts, styles, and other resources may be loaded."
            ),
            recommendation=(
                "Add a Content-Security-Policy header that restricts script, "
                "style, and resource origins to trusted sources, e.g., "
                "\"default-src 'self'\". Start with a report-only policy to "
                "identify breakage before enforcing it."
            ),
        )

    def _check_hsts(self, url: str, headers: dict) -> Finding:
        """
        Check for the presence of a Strict-Transport-Security header.

        Parameters
        ----------
        url : str
            The page's absolute URL (HSTS is only meaningful over HTTPS).
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether HSTS is configured. HSTS instructs
            browsers to only connect to the site over HTTPS, preventing
            downgrade attacks and cookie hijacking via plain HTTP.
        """
        hsts = headers.get("strict-transport-security")
        is_https = urlparse(url).scheme.lower() == "https"

        if hsts:
            return Finding(
                check_id="hsts",
                title="Strict-Transport-Security header present",
                passed=True,
                severity="info",
                description=f"HSTS header found: {hsts}",
            )

        # HSTS is only relevant for HTTPS sites; for HTTP sites this is
        # still flagged but with context that HTTPS must come first.
        description = (
            "No Strict-Transport-Security (HSTS) header was found. HSTS "
            "tells browsers to always use HTTPS for this site, preventing "
            "downgrade attacks and cookie theft over insecure connections."
        )
        if not is_https:
            description += " Note: HSTS should be added once the site is served over HTTPS."

        return Finding(
            check_id="hsts",
            title="Missing Strict-Transport-Security header",
            passed=False,
            severity="medium",
            description=description,
            recommendation=(
                "Add a Strict-Transport-Security header, e.g., "
                "\"max-age=31536000; includeSubDomains\", once the site is "
                "fully served over HTTPS."
            ),
        )

    def _check_xfo(self, headers: dict) -> Finding:
        """
        Check for the presence of an X-Frame-Options header.

        Parameters
        ----------
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether X-Frame-Options is configured.
            This header helps prevent clickjacking attacks by controlling
            whether the page can be embedded in an `<iframe>`.

        Notes
        -----
        A CSP `frame-ancestors` directive provides equivalent (and more
        flexible) protection. This check focuses specifically on the
        X-Frame-Options header as requested, but a comprehensive review
        would also consider CSP `frame-ancestors`.
        """
        xfo = headers.get("x-frame-options")

        if xfo:
            return Finding(
                check_id="xfo",
                title="X-Frame-Options header present",
                passed=True,
                severity="info",
                description=f"X-Frame-Options header found: {xfo}",
            )

        return Finding(
            check_id="xfo",
            title="Missing X-Frame-Options header",
            passed=False,
            severity="medium",
            description=(
                "No X-Frame-Options header was found. Without this header, "
                "the page may be embedded in an `<iframe>` on a malicious "
                "site, enabling clickjacking attacks where users are tricked "
                "into interacting with hidden UI elements."
            ),
            recommendation=(
                "Add an X-Frame-Options header set to \"DENY\" or "
                "\"SAMEORIGIN\", or use a Content-Security-Policy "
                "\"frame-ancestors\" directive for more granular control."
            ),
        )

    def _check_xcto(self, headers: dict) -> Finding:
        """
        Check for the presence of an X-Content-Type-Options header.

        Parameters
        ----------
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether X-Content-Type-Options is set to
            "nosniff". This header prevents browsers from MIME-sniffing
            response content away from the declared Content-Type, which
            can prevent certain content-type-confusion attacks.
        """
        xcto = headers.get("x-content-type-options", "").strip().lower()

        if xcto == "nosniff":
            return Finding(
                check_id="xcto",
                title="X-Content-Type-Options header present",
                passed=True,
                severity="info",
                description="X-Content-Type-Options is set to 'nosniff'.",
            )

        return Finding(
            check_id="xcto",
            title="Missing X-Content-Type-Options header",
            passed=False,
            severity="low",
            description=(
                "No X-Content-Type-Options: nosniff header was found. "
                "Without this header, browsers may try to guess "
                "(\"sniff\") the content type of a response, which can "
                "lead to certain files being executed as scripts when they "
                "shouldn't be."
            ),
            recommendation=(
                "Add the header \"X-Content-Type-Options: nosniff\" to all "
                "HTTP responses."
            ),
        )

    def _check_referrer_policy(self, headers: dict) -> Finding:
        """
        Check for the presence of a Referrer-Policy header.

        Parameters
        ----------
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether a Referrer-Policy is configured.
            This header controls how much referrer information (the URL of
            the previous page) is included with requests made from this
            page, which can affect user privacy and leak sensitive URL
            parameters to third parties.
        """
        referrer_policy = headers.get("referrer-policy")

        if referrer_policy:
            return Finding(
                check_id="referrer_policy",
                title="Referrer-Policy header present",
                passed=True,
                severity="info",
                description=f"Referrer-Policy header found: {referrer_policy}",
            )

        return Finding(
            check_id="referrer_policy",
            title="Missing Referrer-Policy header",
            passed=False,
            severity="low",
            description=(
                "No Referrer-Policy header was found. Without this header, "
                "the browser's default referrer behavior is used, which may "
                "leak full URLs (including potentially sensitive query "
                "parameters) to third-party sites when users click outbound "
                "links."
            ),
            recommendation=(
                "Add a Referrer-Policy header, e.g., "
                "\"strict-origin-when-cross-origin\" or \"no-referrer\", to "
                "limit the referrer information sent to other sites."
            ),
        )

    def _check_permissions_policy(self, headers: dict) -> Finding:
        """
        Check for the presence of a Permissions-Policy header.

        Parameters
        ----------
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether a Permissions-Policy is configured.
            This header allows a site to selectively enable or disable
            browser features and APIs (e.g., camera, microphone,
            geolocation) for itself and any embedded content.
        """
        permissions_policy = headers.get("permissions-policy")

        if permissions_policy:
            return Finding(
                check_id="permissions_policy",
                title="Permissions-Policy header present",
                passed=True,
                severity="info",
                description=f"Permissions-Policy header found: {permissions_policy}",
            )

        return Finding(
            check_id="permissions_policy",
            title="Missing Permissions-Policy header",
            passed=False,
            severity="low",
            description=(
                "No Permissions-Policy header was found. This header lets a "
                "site explicitly control which powerful browser features "
                "(camera, microphone, geolocation, etc.) can be used by the "
                "page and any embedded iframes, reducing the impact of "
                "certain attacks."
            ),
            recommendation=(
                "Add a Permissions-Policy header that disables unused "
                "browser features, e.g., "
                "\"geolocation=(), camera=(), microphone=()\"."
            ),
        )

    def _check_server_header(self, headers: dict) -> Finding:
        """
        Check whether the Server header discloses detailed version information.

        Parameters
        ----------
        headers : dict
            Lowercased HTTP response headers.

        Returns
        -------
        Finding
            A finding indicating whether the Server header is present and,
            if so, whether it appears to disclose specific software
            version information. Detailed version banners can help
            attackers identify known vulnerabilities for that specific
            software version.
        """
        server = headers.get("server", "").strip()

        if not server:
            return Finding(
                check_id="server_header",
                title="Server header not disclosed",
                passed=True,
                severity="info",
                description="No Server header was present in the response.",
            )

        # A simple heuristic: if the value contains digits, it likely
        # includes a version number (e.g., "Apache/2.4.41 (Ubuntu)").
        discloses_version = any(char.isdigit() for char in server)

        if discloses_version:
            return Finding(
                check_id="server_header",
                title="Server header discloses version information",
                passed=False,
                severity="low",
                description=(
                    f"The Server header was found to be \"{server}\", which "
                    "appears to include specific software version "
                    "information. This can help attackers identify known "
                    "vulnerabilities affecting that specific version."
                ),
                recommendation=(
                    "Configure the web server to suppress or generalize the "
                    "Server header (e.g., remove version numbers) to reduce "
                    "information disclosure."
                ),
            )

        return Finding(
            check_id="server_header",
            title="Server header present without version details",
            passed=True,
            severity="info",
            description=f"Server header found: \"{server}\" (no version details detected).",
        )