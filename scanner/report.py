"""
report.py
=========

Purpose
-------
This module generates the final, professional HTML report for a completed
scan. It combines the crawl results, form analysis, header findings, and
security score into a single self-contained HTML file that can be opened
in any browser or attached to a security audit.

Architecture
------------
The module exposes a single class, `ReportGenerator`, with one primary
method, `generate(...)`, which:

1. Loads the Jinja2 HTML template from `templates/report_template.html`.
2. Builds a context dictionary summarizing all scan data (target URL,
   timestamp, score, findings, forms, pages).
3. Renders the template with that context.
4. Writes the rendered HTML to the `reports/` directory, using a filename
   derived from the target domain and timestamp.

This module depends on `score.ScoreResult`, `headers.Finding`, and
`forms.FormInfo`/`crawler.PageResult` only for type hints (via
`TYPE_CHECKING`), and uses `utils.get_timestamp` for filename/timestamp
generation. It uses the `jinja2` templating library for rendering, which
is a lightweight, widely-used dependency well-suited for generating HTML
reports.
"""

from pathlib import Path
from typing import TYPE_CHECKING

from jinja2 import Environment, FileSystemLoader, select_autoescape

from scanner.utils import get_timestamp, setup_logger

if TYPE_CHECKING:
    from scanner.crawler import PageResult
    from scanner.forms import FormInfo
    from scanner.headers import Finding
    from scanner.score import ScoreResult

logger = setup_logger(__name__)

# Severity -> CSS class name mapping used for the score circle color in
# the HTML template.
_SEVERITY_CSS_CLASSES: dict[str, str] = {
    "Excellent": "excellent",
    "Good": "good",
    "Fair": "fair",
    "Poor": "poor",
    "Critical": "critical",
}


class ReportGenerator:
    """
    Generates professional HTML security reports from scan results.

    Attributes
    ----------
    template_dir : Path
        Directory containing the Jinja2 HTML template(s).
    output_dir : Path
        Directory where generated report files are written.
    env : jinja2.Environment
        The configured Jinja2 environment used for template rendering.
    """

    def __init__(
        self,
        template_dir: str | Path = "templates",
        output_dir: str | Path = "reports",
    ) -> None:
        """
        Initialize the report generator.

        Parameters
        ----------
        template_dir : str | Path, optional
            Path to the directory containing `report_template.html`
            (default: "templates").
        output_dir : str | Path, optional
            Path to the directory where generated reports will be saved
            (default: "reports"). The directory is created if it does not
            already exist.
        """
        self.template_dir = Path(template_dir)
        self.output_dir = Path(output_dir)

        # Ensure the output directory exists before any report is written.
        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Configure Jinja2 to load templates from `template_dir` and to
        # autoescape HTML content, which prevents any scanned page content
        # (e.g., a page title containing HTML) from breaking the report's
        # structure or introducing XSS into the report itself.
        self.env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=select_autoescape(["html"]),
        )

    def generate(
        self,
        target_url: str,
        pages: list,
        forms: list,
        findings: list,
        score_result,
    ) -> Path:
        """
        Render and save the full HTML security report.

        Parameters
        ----------
        target_url : str
            The original target URL that was scanned.
        pages : list[PageResult]
            All pages successfully crawled.
        forms : list[FormInfo]
            All forms discovered across the crawled pages.
        findings : list[Finding]
            All security header/configuration findings.
        score_result : ScoreResult
            The computed score, severity, and explanation.

        Returns
        -------
        Path
            The filesystem path to the generated HTML report file.
        """
        template = self.env.get_template("report_template.html")

        context = self._build_context(target_url, pages, forms, findings, score_result)

        rendered_html = template.render(**context)

        output_path = self._build_output_path(target_url)
        output_path.write_text(rendered_html, encoding="utf-8")

        logger.info("Report written to %s", output_path)
        return output_path

    def _build_context(
        self,
        target_url: str,
        pages: list,
        forms: list,
        findings: list,
        score_result,
    ) -> dict:
        """
        Assemble the Jinja2 rendering context from scan results.

        Parameters
        ----------
        target_url : str
            The original target URL that was scanned.
        pages : list[PageResult]
            All pages successfully crawled.
        forms : list[FormInfo]
            All forms discovered across the crawled pages.
        findings : list[Finding]
            All security header/configuration findings.
        score_result : ScoreResult
            The computed score, severity, and explanation.

        Returns
        -------
        dict
            A dictionary of values to pass to `template.render()`.
        """
        # Count how many forms include a password field, useful as a
        # high-level summary statistic in the report.
        password_forms = sum(1 for f in forms if getattr(f, "has_password_field", False))

        # Count failed findings to surface as a headline number.
        failed_findings = sum(1 for finding in findings if not finding.passed)

        return {
            "target_url": target_url,
            "timestamp": get_timestamp(),
            "score": score_result.score,
            "severity": score_result.severity,
            "score_explanation": score_result.explanation,
            "score_css_class": _SEVERITY_CSS_CLASSES.get(score_result.severity, "fair"),
            "pages_scanned": len(pages),
            "forms_found": len(forms),
            "password_forms": password_forms,
            "total_findings": len(findings),
            "failed_findings": failed_findings,
            "findings": findings,
            "forms": forms,
            "pages": pages,
        }

    def _build_output_path(self, target_url: str) -> Path:
        """
        Construct a unique output file path for the report.

        Parameters
        ----------
        target_url : str
            The target URL being scanned, used to derive a readable
            filename component.

        Returns
        -------
        Path
            A path within `self.output_dir`, formatted as
            "<sanitized-domain>_<timestamp>.html".
        """
        from urllib.parse import urlparse

        parsed = urlparse(target_url)
        domain = parsed.netloc or "scan"

        # Replace characters that are unsafe in filenames (e.g., ':' in
        # "host:port") with underscores.
        safe_domain = "".join(c if c.isalnum() or c in ("-", ".") else "_" for c in domain)

        # Use a filesystem-friendly timestamp (no spaces or colons).
        timestamp_str = get_timestamp().replace(" ", "_").replace(":", "-")

        filename = f"{safe_domain}_{timestamp_str}.html"
        return self.output_dir / filename