"""
scanner package
================

This package contains the core modules for WebSentinel AI, a defensive
web application security scanner:

- `crawler`: BFS website crawler (WebsiteCrawler)
- `links`: Link extraction and categorization (extract_links)
- `forms`: HTML form metadata extraction (FormAnalyzer)
- `headers`: HTTP security header analysis (HeaderAnalyzer)
- `score`: Security scoring engine (ScoringEngine)
- `report`: HTML report generation (ReportGenerator)
- `utils`: Shared helper functions (logging, URL validation, timestamps)

IMPORTANT: This tool is intended only for scanning websites that the user
owns or is explicitly authorized to test. It performs passive, read-only
analysis for defensive security auditing purposes.
"""

__version__ = "1.0.0"