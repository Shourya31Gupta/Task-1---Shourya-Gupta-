"""
Password Strength Checker - Core Analysis Module

Provides password validation, entropy calculation, scoring,
and security recommendations following cybersecurity best practices.
"""

import math
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List, Optional, Set, Tuple


class StrengthRating(str, Enum):
    """Overall password strength classification."""

    VERY_WEAK = "VERY WEAK"
    WEAK = "WEAK"
    MODERATE = "MODERATE"
    STRONG = "STRONG"
    VERY_STRONG = "VERY STRONG"


class EntropyRating(str, Enum):
    """Entropy-based security classification."""

    WEAK = "Weak"
    MODERATE = "Moderate"
    STRONG = "Strong"


@dataclass
class PasswordAnalysis:
    """Structured result of a full password security analysis."""

    password_length: int
    has_uppercase: bool
    has_lowercase: bool
    has_digits: bool
    has_special: bool
    has_repeated_chars: bool
    has_sequential: bool
    is_common: bool
    entropy_bits: float
    entropy_rating: EntropyRating
    strength_score: int
    max_score: int
    overall_rating: StrengthRating
    recommendations: List[str] = field(default_factory=list)
    character_set_size: int = 0


# Minimum run length to flag as sequential (e.g., "123", "abc")
SEQUENTIAL_MIN_LENGTH = 3

# Minimum repeat count to flag repeated characters (e.g., "aaa")
REPEAT_MIN_LENGTH = 3

# 32 commonly used special characters for entropy pool sizing
SPECIAL_CHARACTERS = "!@#$%^&*()_+-=[]{}|;':\",./<>?`~\\"
SPECIAL_CHARSET_SIZE = 32


def _get_blacklist_path() -> Path:
    """Resolve path to the common passwords blacklist file."""
    return Path(__file__).parent / "common_passwords.txt"


def load_common_passwords(filepath: Optional[Path] = None) -> Set[str]:
    """
    Load common passwords from a blacklist file.

    Args:
        filepath: Optional custom path to the blacklist file.

    Returns:
        Set of lowercase common passwords.

    Raises:
        FileNotFoundError: If the blacklist file does not exist.
    """
    path = filepath or _get_blacklist_path()
    if not path.exists():
        raise FileNotFoundError(f"Common passwords file not found: {path}")

    passwords: Set[str] = set()
    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            entry = line.strip().lower()
            if entry and not entry.startswith("#"):
                passwords.add(entry)
    return passwords


def has_uppercase(password: str) -> bool:
    """Check if password contains at least one uppercase letter."""
    return any(char.isupper() for char in password)


def has_lowercase(password: str) -> bool:
    """Check if password contains at least one lowercase letter."""
    return any(char.islower() for char in password)


def has_digits(password: str) -> bool:
    """Check if password contains at least one digit."""
    return any(char.isdigit() for char in password)


def has_special_chars(password: str) -> bool:
    """Check if password contains at least one special character."""
    return any(char in SPECIAL_CHARACTERS for char in password)


def has_repeated_characters(password: str, min_repeat: int = REPEAT_MIN_LENGTH) -> bool:
    """
    Detect repeated character runs (e.g., 'aaa', '111').

    Security rationale: Repeated characters reduce effective entropy
    because they shrink the search space for brute-force attacks.
    """
    if len(password) < min_repeat:
        return False
    pattern = re.compile(r"(.)\1{" + str(min_repeat - 1) + r",}")
    return bool(pattern.search(password))


def _is_sequential_run(chars: str) -> bool:
    """Return True if all characters form an ascending or descending sequence."""
    if len(chars) < SEQUENTIAL_MIN_LENGTH:
        return False

    ascending = all(
        ord(chars[i + 1]) - ord(chars[i]) == 1 for i in range(len(chars) - 1)
    )
    descending = all(
        ord(chars[i]) - ord(chars[i + 1]) == 1 for i in range(len(chars) - 1)
    )
    return ascending or descending


def has_sequential_patterns(password: str, min_length: int = SEQUENTIAL_MIN_LENGTH) -> bool:
    """
    Detect sequential patterns in alphabetic and numeric substrings.

    Security rationale: Sequences like '123456' or 'abcdef' are among
    the first patterns attackers and dictionary tools attempt.
    """
    lowered = password.lower()
    for i in range(len(lowered) - min_length + 1):
        for j in range(i + min_length, len(lowered) + 1):
            substring = lowered[i:j]
            if substring.isalpha() or substring.isdigit():
                if _is_sequential_run(substring):
                    return True
    return False


def is_common_password(password: str, blacklist: Optional[Set[str]] = None) -> bool:
    """
    Check if password appears in the common-password blacklist.

    Security rationale: Attackers use breached and default password
    lists before attempting brute force.
    """
    if blacklist is None:
        blacklist = load_common_passwords()
    return password.lower() in blacklist


def calculate_character_set_size(password: str) -> int:
    """
    Determine the effective character pool size for entropy calculation.

    Entropy assumes each position draws from the union of character classes
    present in the password.
    """
    pool_size = 0
    if has_lowercase(password):
        pool_size += 26
    if has_uppercase(password):
        pool_size += 26
    if has_digits(password):
        pool_size += 10
    if has_special_chars(password):
        pool_size += SPECIAL_CHARSET_SIZE
    return pool_size


def calculate_entropy(password: str) -> Tuple[float, int]:
    """
    Calculate password entropy in bits.

    Formula: Entropy = Length × log2(Character Set Size)

    Returns:
        Tuple of (entropy_bits, character_set_size).
    """
    if not password:
        return 0.0, 0

    charset_size = calculate_character_set_size(password)
    if charset_size == 0:
        return 0.0, 0

    entropy = len(password) * math.log2(charset_size)
    return round(entropy, 1), charset_size


def classify_entropy(entropy_bits: float) -> EntropyRating:
    """Classify entropy strength based on bit value."""
    if entropy_bits < 40:
        return EntropyRating.WEAK
    if entropy_bits <= 60:
        return EntropyRating.MODERATE
    return EntropyRating.STRONG


def calculate_strength_score(
    password: str,
    repeated: bool,
    sequential: bool,
    common: bool,
) -> int:
    """
    Compute a 0–10 strength score based on composition and penalties.

    Scoring model:
        - Length tiers: up to 3 points
        - Character variety: up to 4 points (upper, lower, digit, special)
        - Penalties for weak patterns and common passwords
    """
    score = 0
    length = len(password)

    # Length contribution (max 3 points)
    if length >= 12:
        score += 3
    elif length >= 8:
        score += 1

    # Character variety (max 4 points)
    if has_uppercase(password):
        score += 1
    if has_lowercase(password):
        score += 1
    if has_digits(password):
        score += 1
    if has_special_chars(password):
        score += 1

    # Bonus for excellent length
    if length >= 20:
        score += 1

    # Penalties
    if repeated:
        score -= 2
    if sequential:
        score -= 2
    if common:
        score -= 4

    return max(0, min(10, score))


def classify_strength(score: int) -> StrengthRating:
    """Map numeric score to a human-readable strength rating."""
    if score <= 2:
        return StrengthRating.VERY_WEAK
    if score <= 4:
        return StrengthRating.WEAK
    if score <= 6:
        return StrengthRating.MODERATE
    if score <= 8:
        return StrengthRating.STRONG
    return StrengthRating.VERY_STRONG


def generate_recommendations(
    password: str,
    repeated: bool,
    sequential: bool,
    common: bool,
) -> List[str]:
    """
    Build actionable security recommendations from analysis results.

    Returns 'None' as a single-item list when no improvements are needed.
    """
    recommendations: List[str] = []

    if len(password) < 12:
        recommendations.append("Increase password length to at least 12 characters")
    if not has_uppercase(password):
        recommendations.append("Add uppercase letters")
    if not has_lowercase(password):
        recommendations.append("Add lowercase letters")
    if not has_digits(password):
        recommendations.append("Add numbers")
    if not has_special_chars(password):
        recommendations.append("Add special characters (!@#$%^&* etc.)")
    if common:
        recommendations.append("Avoid common passwords — choose a unique passphrase")
    if repeated:
        recommendations.append("Avoid repeated characters (e.g., 'aaa', '111')")
    if sequential:
        recommendations.append("Avoid sequential patterns (e.g., '123456', 'abcdef')")

    if not recommendations:
        return ["None"]

    return recommendations


def analyze_password(
    password: str,
    blacklist: Optional[Set[str]] = None,
) -> PasswordAnalysis:
    """
    Perform a complete password security analysis.

    Args:
        password: The password string to evaluate.
        blacklist: Optional pre-loaded common password set.

    Returns:
        PasswordAnalysis dataclass with full results.
    """
    repeated = has_repeated_characters(password)
    sequential = has_sequential_patterns(password)
    common = is_common_password(password, blacklist) if password else False
    entropy_bits, charset_size = calculate_entropy(password)
    score = calculate_strength_score(password, repeated, sequential, common)

    return PasswordAnalysis(
        password_length=len(password),
        has_uppercase=has_uppercase(password),
        has_lowercase=has_lowercase(password),
        has_digits=has_digits(password),
        has_special=has_special_chars(password),
        has_repeated_chars=repeated,
        has_sequential=sequential,
        is_common=common,
        entropy_bits=entropy_bits,
        entropy_rating=classify_entropy(entropy_bits),
        strength_score=score,
        max_score=10,
        overall_rating=classify_strength(score),
        recommendations=generate_recommendations(password, repeated, sequential, common),
        character_set_size=charset_size,
    )


def format_report(analysis: PasswordAnalysis, colorize: bool = False) -> str:
    """
    Generate a formatted security report string.

    Args:
        analysis: Completed password analysis.
        colorize: If True, wrap output with ANSI color codes (via colorama).

    Returns:
        Multi-line formatted report.
    """
    try:
        from colorama import Fore, Style

        def yes_no(value: bool) -> str:
            if not colorize:
                return "Yes" if value else "No"
            return (
                f"{Fore.GREEN}Yes{Style.RESET_ALL}"
                if value
                else f"{Fore.RED}No{Style.RESET_ALL}"
            )

        def rating_color(rating: StrengthRating) -> str:
            colors = {
                StrengthRating.VERY_WEAK: Fore.RED,
                StrengthRating.WEAK: Fore.RED,
                StrengthRating.MODERATE: Fore.YELLOW,
                StrengthRating.STRONG: Fore.GREEN,
                StrengthRating.VERY_STRONG: Fore.CYAN,
            }
            color = colors.get(rating, Fore.WHITE)
            return f"{color}{rating.value}{Style.RESET_ALL}"

        header = f"{Fore.CYAN}{'=' * 49}{Style.RESET_ALL}" if colorize else "=" * 49
        title = (
            f"{Fore.CYAN}{Style.BRIGHT}PASSWORD SECURITY REPORT{Style.RESET_ALL}"
            if colorize
            else "PASSWORD SECURITY REPORT"
        )
        rating_line = (
            f"Overall Rating  : {rating_color(analysis.overall_rating)}"
            if colorize
            else f"Overall Rating  : {analysis.overall_rating.value}"
        )
    except ImportError:
        def yes_no(value: bool) -> str:
            return "Yes" if value else "No"

        header = "=" * 49
        title = "PASSWORD SECURITY REPORT"
        rating_line = f"Overall Rating  : {analysis.overall_rating.value}"

    lines = [
        header,
        title,
        header,
        f"Password Length : {analysis.password_length}",
        f"Uppercase       : {yes_no(analysis.has_uppercase)}",
        f"Lowercase       : {yes_no(analysis.has_lowercase)}",
        f"Numbers         : {yes_no(analysis.has_digits)}",
        f"Special Chars   : {yes_no(analysis.has_special)}",
        f"Repeated Chars  : {yes_no(analysis.has_repeated_chars)}",
        f"Sequential Data : {yes_no(analysis.has_sequential)}",
        f"Common Password : {yes_no(analysis.is_common)}",
        f"Entropy         : {analysis.entropy_bits} bits ({analysis.entropy_rating.value})",
        "",
        f"Strength Score  : {analysis.strength_score}/{analysis.max_score}",
        rating_line,
        "",
        "Recommendations:",
    ]

    for rec in analysis.recommendations:
        lines.append(f"- {rec}")

    lines.append(header)
    return "\n".join(lines)


def render_progress_bar(score: int, max_score: int = 10, width: int = 30) -> str:
    """
    Render an ASCII progress bar representing password strength.

    Args:
        score: Current strength score.
        max_score: Maximum possible score.
        width: Bar width in characters.

    Returns:
        Formatted progress bar string.
    """
    filled = int((score / max_score) * width)
    empty = width - filled
    bar = "#" * filled + "-" * empty
    return f"[{bar}] {score}/{max_score}"


def export_report(report: str, filepath: str) -> None:
    """
    Export a plain-text security report to a file.

    Strips ANSI color codes before writing.

    Args:
        report: Report content (may contain ANSI codes).
        filepath: Destination file path.
    """
    ansi_escape = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
    clean_report = ansi_escape.sub("", report)

    with open(filepath, "w", encoding="utf-8") as file:
        file.write(clean_report)
        file.write("\n")
