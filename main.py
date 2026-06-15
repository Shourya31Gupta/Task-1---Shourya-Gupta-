"""
Password Strength Checker - CLI Entry Point

Interactive command-line application for evaluating password security
with colorized output, progress bars, and report export.
"""

import argparse
import getpass
import sys
from pathlib import Path
from typing import List, Optional, Set

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(autoreset=True)
    COLORAMA_AVAILABLE = True
except ImportError:
    COLORAMA_AVAILABLE = False

from password_checker import (
    analyze_password,
    export_report,
    format_report,
    load_common_passwords,
    render_progress_bar,
)


def _configure_stdout() -> None:
    """Reconfigure stdout to UTF-8 on Windows for consistent output."""
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def _print_banner() -> None:
    """Display application banner."""
    banner = """
+==================================================+
|         PASSWORD STRENGTH CHECKER v1.0           |
|     Cybersecurity Risk Assessment Tool           |
+==================================================+
"""
    if COLORAMA_AVAILABLE:
        print(f"{Fore.CYAN}{Style.BRIGHT}{banner}{Style.RESET_ALL}")
    else:
        print(banner)


def _print_colored(message: str, color: str = "") -> None:
    """Print a message with optional color."""
    if COLORAMA_AVAILABLE and color:
        print(f"{color}{message}{Style.RESET_ALL}")
    else:
        print(message)


def _get_password(prompt: str = "Enter password: ", hidden: bool = True) -> str:
    """
    Safely read a password from stdin.

    Uses getpass for hidden input; falls back to input() if unavailable.
    """
    try:
        if hidden:
            return getpass.getpass(prompt)
        return input(prompt)
    except (EOFError, KeyboardInterrupt):
        _print_colored("\nOperation cancelled.", Fore.YELLOW if COLORAMA_AVAILABLE else "")
        sys.exit(0)


def run_single_check(
    password: str,
    blacklist: Set[str],
    colorize: bool = True,
    show_progress: bool = True,
) -> str:
    """
    Analyze one password and return the formatted report.

    Args:
        password: Password to evaluate.
        blacklist: Pre-loaded common password set.
        colorize: Enable ANSI-colored output.
        show_progress: Display strength progress bar.

    Returns:
        Formatted report string.
    """
    if not password:
        raise ValueError("Password cannot be empty.")

    analysis = analyze_password(password, blacklist)
    report = format_report(analysis, colorize=colorize and COLORAMA_AVAILABLE)

    print()
    print(report)

    if show_progress:
        bar = render_progress_bar(analysis.strength_score, analysis.max_score)
        label = "Strength Progress"
        if COLORAMA_AVAILABLE and colorize:
            print(f"\n{Fore.MAGENTA}{label}:{Style.RESET_ALL} {bar}")
        else:
            print(f"\n{label}: {bar}")

    return report


def run_interactive_mode(
    blacklist: Set[str],
    colorize: bool = True,
    export_path: Optional[str] = None,
) -> None:
    """
    Interactive loop for testing multiple passwords.

    Type 'quit' or 'exit' to leave the session.
    """
    _print_banner()
    _print_colored(
        "Interactive mode — enter passwords to analyze (type 'quit' to exit).\n",
        Fore.GREEN if COLORAMA_AVAILABLE else "",
    )

    reports: List[str] = []

    while True:
        try:
            password = _get_password("\nEnter password (or 'quit'): ")
        except ValueError as exc:
            _print_colored(f"Error: {exc}", Fore.RED if COLORAMA_AVAILABLE else "")
            continue

        if password.lower() in ("quit", "exit", "q"):
            break

        try:
            report = run_single_check(password, blacklist, colorize=colorize)
            reports.append(report)
        except ValueError as exc:
            _print_colored(f"Error: {exc}", Fore.RED if COLORAMA_AVAILABLE else "")

    if export_path and reports:
        combined = "\n\n".join(reports)
        export_report(combined, export_path)
        _print_colored(f"\nReports exported to: {export_path}", Fore.GREEN if COLORAMA_AVAILABLE else "")


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Password Strength Checker — Cybersecurity Risk Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                          # Interactive mode
  python main.py -p "MyP@ssw0rd123"       # Check a single password
  python main.py -p "test" --no-color     # Plain text output
  python main.py --export report.txt      # Export session reports
        """,
    )
    parser.add_argument(
        "-p", "--password",
        type=str,
        help="Password to analyze (omit for interactive mode)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colorized terminal output",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Hide strength progress bar",
    )
    parser.add_argument(
        "--export",
        type=str,
        metavar="FILE",
        help="Export report(s) to a text file",
    )
    parser.add_argument(
        "--blacklist",
        type=str,
        metavar="FILE",
        help="Custom common-passwords blacklist file",
    )
    return parser


def main() -> None:
    """Main entry point for the Password Strength Checker CLI."""
    _configure_stdout()
    parser = build_parser()
    args = parser.parse_args()

    colorize = not args.no_color

    # Load blacklist
    try:
        blacklist_path = Path(args.blacklist) if args.blacklist else None
        blacklist = load_common_passwords(blacklist_path)
    except FileNotFoundError as exc:
        _print_colored(f"Error: {exc}", Fore.RED if COLORAMA_AVAILABLE else "")
        sys.exit(1)

    if args.password:
        _print_banner()
        try:
            report = run_single_check(
                args.password,
                blacklist,
                colorize=colorize,
                show_progress=not args.no_progress,
            )
            if args.export:
                export_report(report, args.export)
                _print_colored(
                    f"\nReport exported to: {args.export}",
                    Fore.GREEN if COLORAMA_AVAILABLE else "",
                )
        except ValueError as exc:
            _print_colored(f"Error: {exc}", Fore.RED if COLORAMA_AVAILABLE else "")
            sys.exit(1)
    else:
        run_interactive_mode(blacklist, colorize=colorize, export_path=args.export)


if __name__ == "__main__":
    main()
