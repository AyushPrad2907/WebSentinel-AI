# WebSentinel AI

WebSentinel AI is a **defensive Web Application Security Scanner** written in
Python. It crawls a website, discovers internal pages and forms, analyzes
HTTP security headers and HTTPS configuration, computes an overall security
score, and produces a professional HTML report with remediation guidance.

> **Authorized use only.** This tool is intended **only** for analyzing
> websites that you own or are explicitly authorized to test. It performs
> passive, read-only reconnaissance (crawling and inspecting HTTP responses)
> and does **not** attempt to exploit vulnerabilities, submit forms, or
> extract sensitive data.

## Features

- **Website crawling** - breadth-first crawl with configurable depth and
  page limits, restricted to the target's own domain.
- **Link extraction** - categorizes links as internal, external, mailto,
  or in-page fragments.
- **Form analysis** - extracts metadata about forms (action, method, input
  fields, hidden fields, password fields) without submitting anything.
- **Security header analysis** - checks for `Content-Security-Policy`,
  `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`,
  `Referrer-Policy`, `Permissions-Policy`, HTTPS usage, and `Server` header
  disclosure.
- **Security scoring** - starts at 100 and deducts configurable points for
  each missing/misconfigured control, producing a 0-100 score and severity
  rating.
- **Professional HTML reports** - clean, self-contained HTML reports saved
  to the `reports/` directory.

## Project Structure

```text
WebSentinel-AI/
├── app.py                # Main controller / CLI entry point
├── requirements.txt
├── README.md
├── .gitignore
├── scanner/
│   ├── __init__.py
│   ├── crawler.py         # WebsiteCrawler - BFS crawling
│   ├── links.py            # extract_links - link categorization
│   ├── forms.py            # FormAnalyzer - form metadata extraction
│   ├── headers.py          # HeaderAnalyzer - security header checks
│   ├── score.py            # ScoringEngine - 0-100 security score
│   ├── report.py           # ReportGenerator - HTML report rendering
│   └── utils.py            # Shared helpers (logging, URL validation, etc.)
├── reports/                # Generated HTML reports
├── templates/              # Jinja2 HTML report template
├── static/                 # Reserved for future static assets
├── database/               # Reserved for future persistence layer
└── tests/                  # Unit tests
```

## Installation

```bash
git clone <your-repo-url>
cd WebSentinel-AI
python -m venv venv
source venv/bin/activate   # On Windows: venv\Scripts\activate
pip install -r requirements.txt
```

Requires Python 3.12+.

## Usage

```bash
python app.py https://example.com
```

### Optional arguments

```bash
python app.py https://example.com --max-depth 3 --max-pages 100 --timeout 15
```

| Argument      | Default | Description                              |
|---------------|---------|-------------------------------------------|
| `url`         | -       | Target URL to scan (required)             |
| `--max-depth` | 2       | Maximum crawl depth from the seed URL     |
| `--max-pages` | 50      | Maximum number of pages to crawl          |
| `--timeout`   | 10      | HTTP request timeout in seconds           |

After the scan completes, a summary is printed to the console and a full
HTML report is saved to `reports/<domain>_<timestamp>.html`.

## Extending WebSentinel AI

The project is designed for easy extension:

- **New analyzers**: add a new module to `scanner/` (e.g., `cookies.py`)
  following the pattern of `headers.py` (a class with an `analyze()` method
  returning a list of `Finding`-like objects), then wire it into `app.py`
  and `score.py`.
- **AI-powered remediation**: `score.py` and `headers.py` already produce
  structured `Finding` objects with descriptions and recommendations - a
  future module could pass these to an LLM to generate tailored,
  context-aware remediation plans.
- **Alternative report formats**: `report.py` uses Jinja2 templates, so a
  new template (e.g., a PDF or Markdown variant) can be added without
  touching the scanning logic.
- **Persistence**: the `database/` directory is reserved for storing scan
  history (e.g., via SQLite) to track security posture over time.

## Disclaimer

This tool is provided for educational and authorized security assessment
purposes only. The authors are not responsible for misuse. Always obtain
written authorization before scanning any system you do not own.