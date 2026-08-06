"""
Tests for scanner.links
========================
Covers: extract_links and LinkExtractionResult categorization.
"""

import pytest

from scanner.links import LinkExtractionResult, extract_links


# ── helpers ──────────────────────────────────────────────────────────────

SOURCE = "https://example.com"


def _html(*anchors: str) -> str:
    """Build a minimal HTML document from anchor tags."""
    body = "\n".join(anchors)
    return f"<html><body>{body}</body></html>"


# ── LinkExtractionResult defaults ────────────────────────────────────────


class TestLinkExtractionResult:
    def test_default_lists_are_empty(self) -> None:
        r = LinkExtractionResult()
        assert r.internal == []
        assert r.external == []
        assert r.mail == []
        assert r.fragment == []


# ── extract_links ────────────────────────────────────────────────────────


class TestExtractLinksInternal:
    """Internal-link categorization."""

    def test_absolute_internal_link(self) -> None:
        html = _html('<a href="https://example.com/about">About</a>')
        result = extract_links(html, SOURCE)
        assert "https://example.com/about" in result.internal

    def test_relative_path_internal_link(self) -> None:
        html = _html('<a href="/about">About</a>')
        result = extract_links(html, SOURCE)
        assert "https://example.com/about" in result.internal

    def test_relative_link_resolution_in_subdirectory(self) -> None:
        html = _html('<a href="page2">Page 2</a>')
        result = extract_links(html, "https://example.com/dir/")
        assert "https://example.com/dir/page2" in result.internal


class TestExtractLinksExternal:
    """External-link categorization."""

    def test_external_link(self) -> None:
        html = _html('<a href="https://other.com/page">Other</a>')
        result = extract_links(html, SOURCE)
        assert "https://other.com/page" in result.external
        assert result.internal == []


class TestExtractLinksMail:
    """Mailto link categorization."""

    def test_mailto_link(self) -> None:
        html = _html('<a href="mailto:test@example.com">Email</a>')
        result = extract_links(html, SOURCE)
        assert "mailto:test@example.com" in result.mail

    def test_mailto_case_insensitive_scheme(self) -> None:
        html = _html('<a href="MAILTO:admin@example.com">Admin</a>')
        result = extract_links(html, SOURCE)
        assert len(result.mail) == 1


class TestExtractLinksFragment:
    """Fragment / anchor categorization."""

    def test_fragment_only_link(self) -> None:
        html = _html('<a href="#section">Section</a>')
        result = extract_links(html, SOURCE)
        assert "#section" in result.fragment


class TestExtractLinksSkipped:
    """Links that should be ignored entirely."""

    def test_javascript_link_skipped(self) -> None:
        html = _html('<a href="javascript:void(0)">JS</a>')
        result = extract_links(html, SOURCE)
        assert result.internal == []
        assert result.external == []
        assert result.mail == []
        assert result.fragment == []

    def test_tel_link_skipped(self) -> None:
        html = _html('<a href="tel:+1234567890">Call</a>')
        result = extract_links(html, SOURCE)
        assert result.internal == []
        assert result.external == []

    def test_empty_href_skipped(self) -> None:
        html = _html('<a href="">Empty</a>')
        result = extract_links(html, SOURCE)
        assert result.internal == []
        assert result.external == []
        assert result.mail == []
        assert result.fragment == []


class TestExtractLinksDeduplication:
    """Duplicate links should appear only once."""

    def test_duplicate_internal_links_deduplicated(self) -> None:
        html = _html(
            '<a href="/about">A</a>',
            '<a href="/about">B</a>',
        )
        result = extract_links(html, SOURCE)
        assert result.internal.count("https://example.com/about") == 1

    def test_duplicate_external_links_deduplicated(self) -> None:
        html = _html(
            '<a href="https://other.com">1</a>',
            '<a href="https://other.com">2</a>',
        )
        result = extract_links(html, SOURCE)
        assert result.external.count("https://other.com") == 1


class TestExtractLinksEdgeCases:
    """Edge-case and empty inputs."""

    def test_empty_html_returns_empty_result(self) -> None:
        result = extract_links("", SOURCE)
        assert result.internal == []
        assert result.external == []
        assert result.mail == []
        assert result.fragment == []

    def test_no_anchor_tags(self) -> None:
        html = "<html><body><p>No links here</p></body></html>"
        result = extract_links(html, SOURCE)
        assert result.internal == []


class TestExtractLinksMixed:
    """HTML containing a mix of all link types."""

    MIXED_HTML = _html(
        '<a href="/about">Internal</a>',
        '<a href="https://other.com">External</a>',
        '<a href="mailto:a@b.com">Mail</a>',
        '<a href="#top">Fragment</a>',
        '<a href="javascript:alert(1)">JS</a>',
        '<a href="tel:123">Tel</a>',
        '<a href="">Empty</a>',
    )

    def test_mixed_internal(self) -> None:
        r = extract_links(self.MIXED_HTML, SOURCE)
        assert "https://example.com/about" in r.internal

    def test_mixed_external(self) -> None:
        r = extract_links(self.MIXED_HTML, SOURCE)
        assert "https://other.com" in r.external

    def test_mixed_mail(self) -> None:
        r = extract_links(self.MIXED_HTML, SOURCE)
        assert "mailto:a@b.com" in r.mail

    def test_mixed_fragment(self) -> None:
        r = extract_links(self.MIXED_HTML, SOURCE)
        assert "#top" in r.fragment

    def test_mixed_counts(self) -> None:
        """JS, tel, and empty links are excluded; 4 valid categories remain."""
        r = extract_links(self.MIXED_HTML, SOURCE)
        assert len(r.internal) == 1
        assert len(r.external) == 1
        assert len(r.mail) == 1
        assert len(r.fragment) == 1
