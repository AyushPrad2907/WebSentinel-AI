"""
score.py
========

Purpose
-------
This module implements the scoring engine for WebSentinel AI. It takes the
list of `Finding` objects produced by `headers.py` (and potentially other
analyzers in the future) and computes an overall security score for the
scanned site, starting from a perfect score of 100 and deducting
configurable points for each failed check.

Architecture
------------
The module exposes:

- `DEFAULT_DEDUCTIONS`: a dictionary mapping `check_id` strings (matching
  the `check_id` field on `Finding` objects from `headers.py`) to the
  number of points deducted when that check fails.
- `ScoreResult`: a dataclass holding the final score, severity rating, and
  a human-readable explanation.
- `ScoringEngine`: a class with a `calculate(findings)` method that applies
  the deductions and produces a `ScoreResult`.

This module depends only on `headers.Finding` for type hints (imported
under `TYPE_CHECKING` to avoid a hard runtime dependency / circular import
risk) and `utils.py` for logging. `app.py` calls
`ScoringEngine.calculate()` after running the header analysis for the
scanned site.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING

from scanner.utils import setup_logger

if TYPE_CHECKING:
    # Imported only for type checking to avoid unnecessary coupling at
    # runtime; `Finding` objects are duck-typed (any object with
    # `check_id` and `passed` attributes will work).
    from scanner.headers import Finding

logger = setup_logger(__name__)


# Point deductions applied for each failed check, keyed by the `check_id`
# values produced by `HeaderAnalyzer`. These values are intentionally
# centralized here so they can be tuned without modifying `headers.py`.
#
# The deductions are weighted roughly by the security impact of each
# missing control:
#   - HTTPS missing entirely is the most severe (exposes all traffic).
#   - CSP is a strong defense against XSS, so its absence is weighted heavily.
#   - HSTS, XFO are medium-impact protections against downgrade/clickjacking.
#   - XCTO, Referrer-Policy, Permissions-Policy, and Server header
#     disclosure are lower-impact "defense in depth" measures.
DEFAULT_DEDUCTIONS: dict[str, int] = {
    "https": 30,
    "csp": 20,
    "hsts": 10,
    "xfo": 10,
    "xcto": 5,
    "referrer_policy": 5,
    "permissions_policy": 5,
    "server_header": 5,
}


@dataclass
class ScoreResult:
    """
    Represents the outcome of the scoring calculation.

    Attributes
    ----------
    score : int
        The final security score, clamped to the range [0, 100]. A score
        of 100 means no deductions were applied (all checks passed); a
        score of 0 means the maximum possible deductions were reached.
    severity : str
        An overall severity rating derived from the score:
        "Excellent", "Good", "Fair", "Poor", or "Critical".
    explanation : str
        A human-readable summary explaining the score, listing which
        checks failed and how many points each deduction cost.
    """

    score: int
    severity: str
    explanation: str


class ScoringEngine:
    """
    Computes an overall security score based on a set of findings.

    The engine starts at a perfect score of 100 and subtracts a configurable
    number of points for each failed check, as defined in `DEFAULT_DEDUCTIONS`
    (or a custom mapping passed to the constructor). The resulting score is
    clamped to the range [0, 100].
    """

    def __init__(self, deductions: dict[str, int] | None = None) -> None:
        """
        Initialize the scoring engine.

        Parameters
        ----------
        deductions : dict[str, int] | None, optional
            A custom mapping of `check_id` -> points to deduct on failure.
            If not provided, `DEFAULT_DEDUCTIONS` is used. Passing a custom
            mapping allows callers (e.g., future configuration files) to
            tune the scoring weights without modifying this module.
        """
        self.deductions: dict[str, int] = deductions if deductions is not None else DEFAULT_DEDUCTIONS

    def calculate(self, findings: list) -> ScoreResult:
        """
        Calculate the overall security score from a list of findings.

        Parameters
        ----------
        findings : list[Finding]
            A list of `Finding` objects (from `headers.py`), each with at
            least `check_id`, `passed`, `title`, and `severity` attributes.

        Returns
        -------
        ScoreResult
            The computed score, derived severity rating, and an explanation
            string describing each deduction applied.

        Notes
        -----
        - Findings whose `check_id` is not present in `self.deductions` and
          findings where `passed` is True do not affect the score.
        - The score is clamped to a minimum of 0 (it cannot go negative)
          and a maximum of 100.
        """
        score = 100
        deduction_lines: list[str] = []

        for finding in findings:
            if finding.passed:
                continue

            points = self.deductions.get(finding.check_id, 0)
            if points <= 0:
                # No configured deduction for this check_id; skip silently.
                continue

            score -= points
            deduction_lines.append(
                f"-{points} points: {finding.title} (severity: {finding.severity})"
            )

        # Clamp the score to the valid [0, 100] range.
        score = max(0, min(100, score))

        severity = self._severity_for_score(score)
        explanation = self._build_explanation(score, severity, deduction_lines)

        logger.info("Calculated security score: %d (%s)", score, severity)

        return ScoreResult(score=score, severity=severity, explanation=explanation)

    def _severity_for_score(self, score: int) -> str:
        """
        Map a numeric score to a human-readable severity rating.

        Parameters
        ----------
        score : int
            The final clamped score (0-100).

        Returns
        -------
        str
            One of: "Excellent", "Good", "Fair", "Poor", "Critical".

        Rating thresholds
        ------------------
        - 90-100: Excellent
        - 75-89:  Good
        - 50-74:  Fair
        - 25-49:  Poor
        - 0-24:   Critical
        """
        if score >= 90:
            return "Excellent"
        elif score >= 75:
            return "Good"
        elif score >= 50:
            return "Fair"
        elif score >= 25:
            return "Poor"
        else:
            return "Critical"

    def _build_explanation(self, score: int, severity: str, deduction_lines: list[str]) -> str:
        """
        Build a human-readable explanation of the score calculation.

        Parameters
        ----------
        score : int
            The final clamped score.
        severity : str
            The severity rating derived from the score.
        deduction_lines : list[str]
            Lines describing each deduction applied (may be empty if no
            checks failed).

        Returns
        -------
        str
            A multi-line string summarizing how the score was derived.
        """
        if not deduction_lines:
            return (
                f"Final score: {score}/100 ({severity}). "
                "All checked security headers and configurations passed."
            )

        deductions_text = "\n".join(f"  {line}" for line in deduction_lines)
        return (
            f"Final score: {score}/100 ({severity}). "
            f"Started at 100 and applied the following deductions:\n{deductions_text}"
        )