"""
Tests for scanner.headers module.

Covers HeaderAnalyzer.analyze() behavior for all 8 security checks:
https, csp, hsts, xfo, xcto, referrer_policy, permissions_policy, server_header.
"""

import pytest

from scanner.headers import HeaderAnalyzer, Finding


@pytest.fixture
def analyzer():
    """Provide a fresh HeaderAnalyzer instance for each test."""
    return HeaderAnalyzer()


# Full set of security headers that should make every check pass.
ALL_SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=()",
}

HTTPS_URL = "https://example.com"
HTTP_URL = "http://example.com"


def _find(findings: list[Finding], check_id: str) -> Finding:
    """Look up a finding by its check_id."""
    matches = [f for f in findings if f.check_id == check_id]
    assert len(matches) == 1, f"Expected exactly 1 finding for '{check_id}', got {len(matches)}"
    return matches[0]


# ── Count of findings ──────────────────────────────────────────────

class TestFindingsCount:
    def test_analyze_always_returns_exactly_8_findings(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        assert len(findings) == 8

    def test_analyze_returns_8_findings_even_with_empty_headers(self, analyzer):
        findings = analyzer.analyze(HTTP_URL, {})
        assert len(findings) == 8

    def test_all_check_ids_present(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        ids = {f.check_id for f in findings}
        expected = {"https", "csp", "hsts", "xfo", "xcto", "referrer_policy",
                    "permissions_policy", "server_header"}
        assert ids == expected


# ── All headers present + HTTPS → all pass ─────────────────────────

class TestAllPass:
    def test_all_checks_pass_with_full_headers_and_https(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)

        for finding in findings:
            assert finding.passed is True, (
                f"Expected check '{finding.check_id}' to pass, but it failed: "
                f"{finding.description}"
            )
            assert finding.severity == "info"


# ── HTTPS check ─────────────────────────────────────────────────────

class TestHTTPSCheck:
    def test_https_url_passes(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "https")

        assert f.passed is True
        assert f.severity == "info"

    def test_http_url_fails_with_critical_severity(self, analyzer):
        findings = analyzer.analyze(HTTP_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "https")

        assert f.passed is False
        assert f.severity == "critical"


# ── CSP check ───────────────────────────────────────────────────────

class TestCSPCheck:
    def test_csp_present_passes(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "csp")

        assert f.passed is True

    def test_missing_csp_fails_with_high_severity(self, analyzer):
        headers = {k: v for k, v in ALL_SECURE_HEADERS.items()
                   if k != "Content-Security-Policy"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "csp")

        assert f.passed is False
        assert f.severity == "high"


# ── HSTS check ──────────────────────────────────────────────────────

class TestHSTSCheck:
    def test_hsts_present_passes(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "hsts")

        assert f.passed is True

    def test_missing_hsts_fails_with_medium_severity(self, analyzer):
        headers = {k: v for k, v in ALL_SECURE_HEADERS.items()
                   if k != "Strict-Transport-Security"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "hsts")

        assert f.passed is False
        assert f.severity == "medium"


# ── XFO check ───────────────────────────────────────────────────────

class TestXFOCheck:
    def test_xfo_present_passes(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "xfo")

        assert f.passed is True

    def test_missing_xfo_fails_with_medium_severity(self, analyzer):
        headers = {k: v for k, v in ALL_SECURE_HEADERS.items()
                   if k != "X-Frame-Options"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "xfo")

        assert f.passed is False
        assert f.severity == "medium"


# ── XCTO check ──────────────────────────────────────────────────────

class TestXCTOCheck:
    def test_xcto_nosniff_passes(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "xcto")

        assert f.passed is True

    def test_xcto_present_but_not_nosniff_fails(self, analyzer):
        headers = {**ALL_SECURE_HEADERS, "X-Content-Type-Options": "none"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "xcto")

        assert f.passed is False

    def test_xcto_missing_fails(self, analyzer):
        headers = {k: v for k, v in ALL_SECURE_HEADERS.items()
                   if k != "X-Content-Type-Options"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "xcto")

        assert f.passed is False


# ── Server header check ────────────────────────────────────────────

class TestServerHeaderCheck:
    def test_no_server_header_passes(self, analyzer):
        findings = analyzer.analyze(HTTPS_URL, ALL_SECURE_HEADERS)
        f = _find(findings, "server_header")

        assert f.passed is True

    def test_server_with_version_fails_with_low_severity(self, analyzer):
        headers = {**ALL_SECURE_HEADERS, "Server": "Apache/2.4.41"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "server_header")

        assert f.passed is False
        assert f.severity == "low"

    def test_server_without_version_passes(self, analyzer):
        headers = {**ALL_SECURE_HEADERS, "Server": "nginx"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "server_header")

        assert f.passed is True

    def test_server_with_version_and_os_fails(self, analyzer):
        headers = {**ALL_SECURE_HEADERS, "Server": "Apache/2.4.41 (Ubuntu)"}
        findings = analyzer.analyze(HTTPS_URL, headers)
        f = _find(findings, "server_header")

        assert f.passed is False
        assert f.severity == "low"


# ── Case-insensitive header keys ───────────────────────────────────

class TestCaseInsensitiveHeaders:
    def test_lowercase_header_keys_are_recognized(self, analyzer):
        headers = {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
        }
        findings = analyzer.analyze(HTTPS_URL, headers)

        for finding in findings:
            assert finding.passed is True, (
                f"Check '{finding.check_id}' should pass with lowercase headers, "
                f"but failed: {finding.description}"
            )

    def test_mixed_case_header_keys_are_recognized(self, analyzer):
        headers = {
            "CONTENT-SECURITY-POLICY": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
            "X-FRAME-OPTIONS": "DENY",
            "x-content-type-options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "PERMISSIONS-POLICY": "geolocation=()",
        }
        findings = analyzer.analyze(HTTPS_URL, headers)

        for finding in findings:
            assert finding.passed is True, (
                f"Check '{finding.check_id}' should pass with mixed-case headers, "
                f"but failed: {finding.description}"
            )


# ── Finding dataclass ──────────────────────────────────────────────

class TestFindingDataclass:
    def test_finding_attributes(self):
        f = Finding(
            check_id="test",
            title="Test Finding",
            passed=True,
            severity="info",
            description="A test finding.",
        )
        assert f.check_id == "test"
        assert f.title == "Test Finding"
        assert f.passed is True
        assert f.severity == "info"
        assert f.description == "A test finding."
        assert f.recommendation == ""

    def test_finding_recommendation_default(self):
        f = Finding(
            check_id="x",
            title="X",
            passed=False,
            severity="high",
            description="desc",
        )
        assert f.recommendation == ""
