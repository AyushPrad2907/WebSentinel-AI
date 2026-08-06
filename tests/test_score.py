"""Tests for scanner.score module."""

import pytest
from types import SimpleNamespace

from scanner.score import DEFAULT_DEDUCTIONS, ScoreResult, ScoringEngine


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def make_finding(check_id, passed, title="Test", severity="info"):
    """Create a mock Finding object using SimpleNamespace."""
    return SimpleNamespace(check_id=check_id, passed=passed, title=title, severity=severity)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def engine():
    """A ScoringEngine with default deductions."""
    return ScoringEngine()


@pytest.fixture
def all_pass_findings():
    """Findings where every check passes."""
    return [make_finding(cid, passed=True) for cid in DEFAULT_DEDUCTIONS]


@pytest.fixture
def all_fail_findings():
    """Findings where every check fails."""
    return [
        make_finding(cid, passed=False, title=f"Missing {cid}", severity="high")
        for cid in DEFAULT_DEDUCTIONS
    ]


# ---------------------------------------------------------------------------
# DEFAULT_DEDUCTIONS sanity check
# ---------------------------------------------------------------------------

def test_default_deductions_values():
    """Verify the expected deduction values are present."""
    expected = {
        "https": 30,
        "csp": 20,
        "hsts": 10,
        "xfo": 10,
        "xcto": 5,
        "referrer_policy": 5,
        "permissions_policy": 5,
        "server_header": 5,
    }
    assert DEFAULT_DEDUCTIONS == expected


def test_default_deductions_sum():
    """Total default deductions should be 90."""
    assert sum(DEFAULT_DEDUCTIONS.values()) == 90


# ---------------------------------------------------------------------------
# All findings pass
# ---------------------------------------------------------------------------

def test_calculate_all_pass_score(engine, all_pass_findings):
    """When every check passes the score should be 100."""
    result = engine.calculate(all_pass_findings)
    assert result.score == 100


def test_calculate_all_pass_severity(engine, all_pass_findings):
    """All-pass result should have 'Excellent' severity."""
    result = engine.calculate(all_pass_findings)
    assert result.severity == "Excellent"


def test_calculate_all_pass_explanation(engine, all_pass_findings):
    """Explanation should mention all checks passed."""
    result = engine.calculate(all_pass_findings)
    assert "All checked" in result.explanation


# ---------------------------------------------------------------------------
# All findings fail
# ---------------------------------------------------------------------------

def test_calculate_all_fail_score(engine, all_fail_findings):
    """100 - 90 total deductions = score of 10."""
    result = engine.calculate(all_fail_findings)
    assert result.score == 10


def test_calculate_all_fail_severity(engine, all_fail_findings):
    """A score of 10 should map to 'Critical'."""
    result = engine.calculate(all_fail_findings)
    assert result.severity == "Critical"


# ---------------------------------------------------------------------------
# Single failures
# ---------------------------------------------------------------------------

def test_calculate_single_https_failure(engine):
    """Failing only the https check: 100 - 30 = 70 → 'Fair'."""
    findings = [make_finding("https", passed=False, title="No HTTPS", severity="critical")]
    result = engine.calculate(findings)
    assert result.score == 70
    assert result.severity == "Fair"


def test_calculate_single_xcto_failure(engine):
    """Failing only the xcto check: 100 - 5 = 95 → 'Excellent'."""
    findings = [make_finding("xcto", passed=False, title="No XCTO", severity="low")]
    result = engine.calculate(findings)
    assert result.score == 95
    assert result.severity == "Excellent"


# ---------------------------------------------------------------------------
# Unknown check_id
# ---------------------------------------------------------------------------

def test_calculate_unknown_check_id_no_deduction(engine):
    """A failing finding with an unknown check_id should not reduce the score."""
    findings = [make_finding("unknown_check", passed=False)]
    result = engine.calculate(findings)
    assert result.score == 100


def test_calculate_unknown_check_id_severity(engine):
    """Unknown failing check_id still yields 'Excellent' (score stays 100)."""
    findings = [make_finding("unknown_check", passed=False)]
    result = engine.calculate(findings)
    assert result.severity == "Excellent"


# ---------------------------------------------------------------------------
# Score clamped to 0
# ---------------------------------------------------------------------------

def test_calculate_score_clamped_to_zero():
    """Custom deductions exceeding 100 should result in a score of 0."""
    huge_deductions = {"a": 60, "b": 60}
    engine = ScoringEngine(deductions=huge_deductions)
    findings = [
        make_finding("a", passed=False, title="Check A", severity="critical"),
        make_finding("b", passed=False, title="Check B", severity="critical"),
    ]
    result = engine.calculate(findings)
    assert result.score == 0
    assert result.severity == "Critical"


# ---------------------------------------------------------------------------
# Custom deductions override defaults
# ---------------------------------------------------------------------------

def test_custom_deductions_override():
    """ScoringEngine should use supplied deductions, not defaults."""
    custom = {"https": 50}
    engine = ScoringEngine(deductions=custom)
    findings = [make_finding("https", passed=False, title="No HTTPS", severity="critical")]
    result = engine.calculate(findings)
    assert result.score == 50
    assert result.severity == "Fair"


def test_custom_deductions_ignores_default_keys():
    """When custom deductions are given, default keys not in custom are ignored."""
    custom = {"custom_key": 10}
    engine = ScoringEngine(deductions=custom)
    # "csp" is in DEFAULT_DEDUCTIONS but not in custom, so it shouldn't deduct
    findings = [make_finding("csp", passed=False)]
    result = engine.calculate(findings)
    assert result.score == 100


# ---------------------------------------------------------------------------
# Severity thresholds (boundary values)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "score_val, expected_severity",
    [
        (100, "Excellent"),
        (90, "Excellent"),
        (89, "Good"),
        (75, "Good"),
        (74, "Fair"),
        (50, "Fair"),
        (49, "Poor"),
        (25, "Poor"),
        (24, "Critical"),
        (0, "Critical"),
    ],
)
def test_severity_thresholds(score_val, expected_severity):
    """Verify each severity boundary maps correctly."""
    engine = ScoringEngine()
    # Use _severity_for_score directly for precise boundary testing
    assert engine._severity_for_score(score_val) == expected_severity


# ---------------------------------------------------------------------------
# Explanation content
# ---------------------------------------------------------------------------

def test_explanation_contains_deduction_details(engine):
    """When checks fail the explanation should list the deduction lines."""
    findings = [
        make_finding("https", passed=False, title="No HTTPS", severity="critical"),
        make_finding("csp", passed=False, title="No CSP", severity="high"),
    ]
    result = engine.calculate(findings)
    assert "-30 points" in result.explanation
    assert "No HTTPS" in result.explanation
    assert "-20 points" in result.explanation
    assert "No CSP" in result.explanation
    assert "deductions" in result.explanation.lower()


def test_explanation_all_pass_message(engine, all_pass_findings):
    """When all checks pass the explanation should say 'All checked'."""
    result = engine.calculate(all_pass_findings)
    assert "All checked" in result.explanation
    assert "100/100" in result.explanation


def test_explanation_contains_severity(engine, all_fail_findings):
    """The explanation should mention the severity rating."""
    result = engine.calculate(all_fail_findings)
    assert result.severity in result.explanation


# ---------------------------------------------------------------------------
# ScoreResult dataclass
# ---------------------------------------------------------------------------

def test_score_result_fields():
    """ScoreResult should hold score, severity, and explanation."""
    sr = ScoreResult(score=85, severity="Good", explanation="Test explanation")
    assert sr.score == 85
    assert sr.severity == "Good"
    assert sr.explanation == "Test explanation"


# ---------------------------------------------------------------------------
# Empty findings list
# ---------------------------------------------------------------------------

def test_calculate_empty_findings(engine):
    """An empty findings list should give a perfect score."""
    result = engine.calculate([])
    assert result.score == 100
    assert result.severity == "Excellent"
    assert "All checked" in result.explanation


# ---------------------------------------------------------------------------
# Mix of pass and fail
# ---------------------------------------------------------------------------

def test_calculate_mixed_pass_fail(engine):
    """Only failed findings should contribute deductions."""
    findings = [
        make_finding("https", passed=True),
        make_finding("csp", passed=False, title="No CSP", severity="high"),
        make_finding("hsts", passed=True),
        make_finding("xfo", passed=False, title="No XFO", severity="medium"),
    ]
    result = engine.calculate(findings)
    # 100 - 20 (csp) - 10 (xfo) = 70
    assert result.score == 70
    assert result.severity == "Fair"
