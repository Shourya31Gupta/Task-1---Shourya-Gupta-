"""
Unit tests for the Password Strength Checker module.
"""

import math
import tempfile
from pathlib import Path

import pytest

from password_checker import (
    EntropyRating,
    StrengthRating,
    analyze_password,
    calculate_entropy,
    calculate_strength_score,
    classify_entropy,
    classify_strength,
    format_report,
    generate_recommendations,
    has_digits,
    has_lowercase,
    has_repeated_characters,
    has_sequential_patterns,
    has_special_chars,
    has_uppercase,
    is_common_password,
    load_common_passwords,
    render_progress_bar,
)


# ---------------------------------------------------------------------------
# Character class detection
# ---------------------------------------------------------------------------

class TestCharacterDetection:
    def test_uppercase_present(self):
        assert has_uppercase("Hello") is True
        assert has_uppercase("hello") is False

    def test_lowercase_present(self):
        assert has_lowercase("Hello") is True
        assert has_lowercase("HELLO") is False

    def test_digits_present(self):
        assert has_digits("pass1") is True
        assert has_digits("password") is False

    def test_special_chars_present(self):
        assert has_special_chars("pass!") is True
        assert has_special_chars("password") is False


# ---------------------------------------------------------------------------
# Pattern detection
# ---------------------------------------------------------------------------

class TestPatternDetection:
    def test_repeated_characters(self):
        assert has_repeated_characters("aaa") is True
        assert has_repeated_characters("aabaa") is False

    def test_sequential_numbers(self):
        assert has_sequential_patterns("pass123word") is True
        assert has_sequential_patterns("987654") is True

    def test_sequential_letters(self):
        assert has_sequential_patterns("xyzpass") is True
        assert has_sequential_patterns("random") is False

    def test_no_sequential_in_strong_password(self):
        assert has_sequential_patterns("K9#mPx!vL2@n") is False


# ---------------------------------------------------------------------------
# Entropy
# ---------------------------------------------------------------------------

class TestEntropy:
    def test_empty_password(self):
        entropy, charset = calculate_entropy("")
        assert entropy == 0.0
        assert charset == 0

    def test_entropy_formula(self):
        password = "Aa1!"
        entropy, charset = calculate_entropy(password)
        expected = len(password) * math.log2(charset)
        assert entropy == round(expected, 1)
        assert charset == 26 + 26 + 10 + 32  # lower + upper + digits + special

    def test_entropy_classification(self):
        assert classify_entropy(30) == EntropyRating.WEAK
        assert classify_entropy(50) == EntropyRating.MODERATE
        assert classify_entropy(70) == EntropyRating.STRONG


# ---------------------------------------------------------------------------
# Scoring and classification
# ---------------------------------------------------------------------------

class TestScoring:
    def test_strong_password_score(self):
        score = calculate_strength_score("K9#mPx!vL2@nQ", False, False, False)
        assert score >= 7

    def test_common_password_penalty(self):
        score = calculate_strength_score("password", False, False, True)
        assert score == 0

    def test_sequential_penalty(self):
        base = calculate_strength_score("abcdefgh", False, False, False)
        penalized = calculate_strength_score("abcdefgh", False, True, False)
        assert penalized < base

    def test_strength_classification(self):
        assert classify_strength(1) == StrengthRating.VERY_WEAK
        assert classify_strength(4) == StrengthRating.WEAK
        assert classify_strength(6) == StrengthRating.MODERATE
        assert classify_strength(8) == StrengthRating.STRONG
        assert classify_strength(10) == StrengthRating.VERY_STRONG


# ---------------------------------------------------------------------------
# Common password blacklist
# ---------------------------------------------------------------------------

class TestBlacklist:
    def test_load_blacklist(self):
        passwords = load_common_passwords()
        assert "password" in passwords
        assert "123456" in passwords

    def test_custom_blacklist_file(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as tmp:
            tmp.write("custompass\n# comment\n\nanotherpass\n")
            tmp_path = Path(tmp.name)

        try:
            passwords = load_common_passwords(tmp_path)
            assert passwords == {"custompass", "anotherpass"}
        finally:
            tmp_path.unlink()

    def test_is_common_password(self):
        blacklist = {"password", "admin"}
        assert is_common_password("Password", blacklist) is True
        assert is_common_password("UniqueP@ss1!", blacklist) is False


# ---------------------------------------------------------------------------
# Recommendations
# ---------------------------------------------------------------------------

class TestRecommendations:
    def test_no_recommendations_for_strong_password(self):
        recs = generate_recommendations("K9#mPx!vL2@nQ", False, False, False)
        assert recs == ["None"]

    def test_missing_uppercase_recommendation(self):
        recs = generate_recommendations("lowercase1!", False, False, False)
        assert any("uppercase" in r.lower() for r in recs)

    def test_common_password_recommendation(self):
        recs = generate_recommendations("password", False, False, True)
        assert any("common" in r.lower() for r in recs)


# ---------------------------------------------------------------------------
# Full analysis and reporting
# ---------------------------------------------------------------------------

class TestFullAnalysis:
    def test_analyze_strong_password(self):
        result = analyze_password("K9#mPx!vL2@nQ")
        assert result.overall_rating in (StrengthRating.STRONG, StrengthRating.VERY_STRONG)
        assert result.entropy_bits > 60
        assert result.recommendations == ["None"]

    def test_analyze_weak_password(self):
        result = analyze_password("password")
        assert result.is_common is True
        assert result.overall_rating == StrengthRating.VERY_WEAK

    def test_format_report_contains_key_fields(self):
        result = analyze_password("Test@1234")
        report = format_report(result, colorize=False)
        assert "PASSWORD SECURITY REPORT" in report
        assert "Entropy" in report
        assert "Strength Score" in report
        assert "Recommendations:" in report

    def test_progress_bar_full(self):
        bar = render_progress_bar(10, 10)
        assert "10/10" in bar
        assert "#" in bar

    def test_progress_bar_empty(self):
        bar = render_progress_bar(0, 10)
        assert "0/10" in bar
        assert "-" in bar
