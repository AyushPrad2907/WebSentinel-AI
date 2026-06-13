#!/usr/bin/env python3
"""
app.py
======

Purpose
-------
This is the main entry point and controller for WebSentinel AI. It ties
together all the modules in the `scanner` package to perform a complete
security scan of an authorized target website:

1. Accept and validate a target URL (from command-line arguments).
2. Crawl the site to discover internal pages (`scanner.crawler`).
3. Analyze forms on each page (`scanner.forms`).
4. Analyze HTTP security headers (`scanner.headers`).
5. Calculate an overall security score (`scanner.score`).
6. Generate a professional HTML report (`scanner.report`).
7. Print a concise summary to the console.

IMPORTANT - AUTHORIZED USE ONLY
--------------------------------
This tool must only be used against websites that you own or have
explicit, documented authorization to test. Scanning third-party websites
without permission may be illegal in your jurisdiction. This tool performs
passive reconnaissance only (crawling and header/form inspection) - it does
not attempt to exploit vulnerabilities.

Architecture
------------
`app.py` acts purely as an orchestrator/controller: it contains no security
analysis logic itself. All logic lives in the focused modules under
`scanner/`. This keeps `app.py` simple, readable, and easy to extend (for
example, with additional analyzers or alternative report formats) without
modifying the orchestration flow.

Usage
-----
    python app.py https://example.com
    python app.py https://example.com --max-depth 3 --max-pages 100
"""

import argparse
import sys

from scanner.crawler import WebsiteCrawler
from scanner.forms import FormAnalyzer
from scanner.headers import HeaderAnalyzer
from scanner.report import ReportGenerator
from scanner.score import ScoringEngine
from scanner.utils import Colors, colorize, colorize_severity, is_valid_url, setup_logger

logger = setup_logger("websentinel.app")


def parse_arguments() -> argparse.Namespace:
    """
    Parse and return command-line arguments for the scanner.

    Returns
    -------
    argparse.Namespace
        Parsed arguments with attributes: `url`, `max_depth`, `max_pages`,
        `timeout`.
    """
    parser = argparse.ArgumentParser(
        prog="WebSentinel AI",
        description=(
            "WebSentinel AI - Defensive Web Application Security Scanner. "
            "Only scan websites you own or are explicitly authorized to test."
        ),
    )

    parser.add_argument(
        "url",
        help="The target URL to scan (e.g., https://example.com). "
             "Must be a site you own or are authorized to test.",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=2,
        help="Maximum crawl depth from the seed URL (default: 2).",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=50,
        help="Maximum number of pages to crawl (default: 50).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="HTTP request timeout in seconds (default: 10).",
    )

    return parser.parse_args()


def run_scan(target_url: str, max_depth: int, max_pages: int, timeout: int) -> int:
    """
    Execute a full scan of the target URL and generate a report.

    Parameters
    ----------
    target_url : str
        The validated target URL to scan.
    max_depth : int
        Maximum crawl depth.
    max_pages : int
        Maximum number of pages to crawl.
    timeout : int
        HTTP request timeout in seconds.

    Returns
    -------
    int
        Process exit code: 0 on success, non-zero on failure.
    """
    logger.info("Starting WebSentinel AI scan of: %s", target_url)
    logger.info("Configuration: max_depth=%d, max_pages=%d, timeout=%ds", max_depth, max_pages, timeout)

    # --- Step 1: Crawl the site to discover pages ---
    crawler = WebsiteCrawler(
        start_url=target_url,
        max_depth=max_depth,
        max_pages=max_pages,
        timeout=timeout,
    )

    try:
        pages = crawler.crawl()
    except Exception as exc:  # noqa: BLE001 - top-level guard for unexpected crawl errors
        logger.error("Crawl failed unexpectedly: %s", exc)
        return 1

    if not pages:
        logger.error("No pages could be fetched from %s. Aborting scan.", target_url)
        return 1

    # --- Step 2: Analyze forms on every crawled page ---
    form_analyzer = FormAnalyzer()
    all_forms = []

    for page in pages:
        try:
            page_forms = form_analyzer.analyze(page.html, page.url)
            all_forms.extend(page_forms)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Form analysis failed for %s: %s", page.url, exc)

    logger.info("Form analysis complete. %d form(s) found across %d page(s).", len(all_forms), len(pages))

    # --- Step 3: Analyze HTTP security headers ---
    # Security headers are typically configured site-wide via the web
    # server or a reverse proxy, so we analyze the headers from the seed
    # page (the first page in the crawl results, which is always the
    # starting URL) to represent the site's overall header configuration.
    header_analyzer = HeaderAnalyzer()
    seed_page = pages[0]

    try:
        findings = header_analyzer.analyze(seed_page.url, seed_page.headers)
    except Exception as exc:  # noqa: BLE001
        logger.error("Header analysis failed: %s", exc)
        return 1

    logger.info("Header analysis complete. %d check(s) performed.", len(findings))

    # --- Step 4: Calculate the overall security score ---
    scoring_engine = ScoringEngine()
    score_result = scoring_engine.calculate(findings)

    # --- Step 5: Generate the HTML report ---
    report_generator = ReportGenerator(template_dir="templates", output_dir="reports")

    try:
        report_path = report_generator.generate(
            target_url=target_url,
            pages=pages,
            forms=all_forms,
            findings=findings,
            score_result=score_result,
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("Report generation failed: %s", exc)
        return 1

    # --- Step 6: Display a concise summary to the console ---
    print_summary(target_url, pages, all_forms, findings, score_result, report_path)

    return 0


def print_summary(target_url, pages, forms, findings, score_result, report_path) -> None:
    """
    Print a concise, color-coded, human-readable summary of the scan results
    to stdout.

    Parameters
    ----------
    target_url : str
        The scanned target URL.
    pages : list[PageResult]
        All pages successfully crawled.
    forms : list[FormInfo]
        All forms discovered across crawled pages.
    findings : list[Finding]
        All security header/configuration findings.
    score_result : ScoreResult
        The computed score, severity, and explanation.
    report_path : Path
        Filesystem path to the generated HTML report.

    Notes
    -----
    Colors are applied via `scanner.utils.colorize` / `colorize_severity`,
    which automatically fall back to plain text when stdout is not a TTY
    (e.g., when output is piped or redirected to a file), so this remains
    safe for logs and CI pipelines.
    """
    failed = [f for f in findings if not f.passed]

    header_line = colorize("=" * 60, Colors.CYAN, bold=True)
    title_line = colorize("WebSentinel AI - Scan Summary", Colors.BRIGHT_CYAN, bold=True)

    print("\n" + header_line)
    print(title_line)
    print(header_line)

    print(f"{colorize('Target URL:', Colors.BOLD):<25} {colorize(target_url, Colors.BRIGHT_BLUE)}")
    print(f"{colorize('Pages crawled:', Colors.BOLD):<25} {len(pages)}")
    print(f"{colorize('Forms found:', Colors.BOLD):<25} {len(forms)}")

    score_text = f"{score_result.score}/100 ({score_result.severity})"
    print(f"{colorize('Security score:', Colors.BOLD):<25} "
          f"{colorize_severity(score_text, score_result.severity, bold=True)}")

    issues_color = Colors.BRIGHT_RED if failed else Colors.BRIGHT_GREEN
    print(f"{colorize('Issues found:', Colors.BOLD):<25} {colorize(str(len(failed)), issues_color, bold=True)}")

    if failed:
        print("\n" + colorize("Top issues:", Colors.BOLD, bold=True))
        for finding in failed:
            severity_label = colorize_severity(f"[{finding.severity.upper()}]", finding.severity, bold=True)
            print(f"  - {severity_label} {finding.title}")
    else:
        print("\n" + colorize("No issues found - all checks passed!", Colors.BRIGHT_GREEN, bold=True))

    print(f"\n{colorize('Full report saved to:', Colors.BOLD)} {colorize(str(report_path), Colors.BRIGHT_MAGENTA)}")
    print(header_line + "\n")


def main() -> None:
    """
    Application entry point: parse arguments, validate the URL, and run the scan.
    """
    args = parse_arguments()

    if not is_valid_url(args.url):
        logger.error(
            "Invalid URL: %r. Please provide a full URL including the scheme, "
            "e.g., https://example.com",
            args.url,
        )
        sys.exit(1)

    print(
        "\n"
        + colorize("WebSentinel AI - Defensive Web Application Security Scanner", Colors.BRIGHT_CYAN, bold=True)
        + "\n"
        + colorize(
            "REMINDER: Only scan websites you own or are explicitly authorized to test.",
            Colors.YELLOW,
            bold=True,
        )
        + "\n"
    )

    exit_code = run_scan(
        target_url=args.url,
        max_depth=args.max_depth,
        max_pages=args.max_pages,
        timeout=args.timeout,
    )

    sys.exit(exit_code)


if __name__ == "__main__":
    main()