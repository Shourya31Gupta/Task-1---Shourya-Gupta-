"""
Password Strength Checker - Web UI (Flask)

Localhost web application for password security analysis.
Passwords are analyzed in memory only and never stored or logged.
"""

from flask import Flask, jsonify, render_template, request

from password_checker import (
    analyze_password,
    format_report,
    load_common_passwords,
)

app = Flask(__name__)

# Load blacklist once at startup
BLACKLIST = load_common_passwords()


@app.route("/")
def index():
    """Serve the main UI."""
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def analyze():
    """
    Analyze a submitted password and return a JSON security report.

    The password is never persisted — only processed in memory.
    """
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")

    if not isinstance(password, str):
        return jsonify({"error": "Invalid password input."}), 400

    if not password:
        return jsonify({"error": "Password cannot be empty."}), 400

    if len(password) > 256:
        return jsonify({"error": "Password exceeds maximum length (256 characters)."}), 400

    analysis = analyze_password(password, BLACKLIST)
    report_text = format_report(analysis, colorize=False)

    return jsonify({
        "password_length": analysis.password_length,
        "has_uppercase": analysis.has_uppercase,
        "has_lowercase": analysis.has_lowercase,
        "has_digits": analysis.has_digits,
        "has_special": analysis.has_special,
        "has_repeated_chars": analysis.has_repeated_chars,
        "has_sequential": analysis.has_sequential,
        "is_common": analysis.is_common,
        "entropy_bits": analysis.entropy_bits,
        "entropy_rating": analysis.entropy_rating.value,
        "strength_score": analysis.strength_score,
        "max_score": analysis.max_score,
        "overall_rating": analysis.overall_rating.value,
        "recommendations": analysis.recommendations,
        "report_text": report_text,
    })


if __name__ == "__main__":
    print("Password Strength Checker — Web UI")
    print("Open http://127.0.0.1:5000 in your browser")
    app.run(host="127.0.0.1", port=5000, debug=True)
