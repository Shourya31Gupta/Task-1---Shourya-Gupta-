/**
 * Password Strength Checker — Web UI Frontend
 */

const passwordInput = document.getElementById("password");
const toggleBtn = document.getElementById("toggle-visibility");
const analyzeBtn = document.getElementById("analyze-btn");
const clearBtn = document.getElementById("clear-btn");
const exportBtn = document.getElementById("export-btn");
const errorMessage = document.getElementById("error-message");
const resultsSection = document.getElementById("results");

let lastReportText = "";

const RATING_CLASS_MAP = {
    "VERY WEAK": "very-weak",
    "WEAK": "weak",
    "MODERATE": "moderate",
    "STRONG": "strong",
    "VERY STRONG": "very-strong",
};

/** Toggle password field visibility. */
toggleBtn.addEventListener("click", () => {
    const isHidden = passwordInput.type === "password";
    passwordInput.type = isHidden ? "text" : "password";
    toggleBtn.textContent = isHidden ? "Hide" : "Show";
});

/** Analyze on button click. */
analyzeBtn.addEventListener("click", analyzePassword);

/** Analyze on Enter key. */
passwordInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
        analyzePassword();
    }
});

/** Clear form and results. */
clearBtn.addEventListener("click", () => {
    passwordInput.value = "";
    passwordInput.type = "password";
    toggleBtn.textContent = "Show";
    hideError();
    resultsSection.classList.add("hidden");
    passwordInput.focus();
});

/** Download plain-text report. */
exportBtn.addEventListener("click", () => {
    if (!lastReportText) return;

    const blob = new Blob([lastReportText + "\n"], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "password_security_report.txt";
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
});

/**
 * Send password to the local API and render results.
 */
async function analyzePassword() {
    const password = passwordInput.value;

    hideError();
    setLoading(true);

    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password }),
        });

        const data = await response.json();

        if (!response.ok) {
            showError(data.error || "Analysis failed.");
            resultsSection.classList.add("hidden");
            return;
        }

        renderResults(data);
        resultsSection.classList.remove("hidden");
    } catch {
        showError("Could not connect to the server. Make sure app.py is running.");
        resultsSection.classList.add("hidden");
    } finally {
        setLoading(false);
    }
}

/**
 * Render analysis data into the UI.
 * @param {Object} data - API response payload
 */
function renderResults(data) {
    lastReportText = data.report_text;

    const ratingBadge = document.getElementById("rating-badge");
    const ratingClass = RATING_CLASS_MAP[data.overall_rating] || "moderate";
    ratingBadge.textContent = data.overall_rating;
    ratingBadge.className = `rating-badge rating-badge--${ratingClass}`;

    document.getElementById("strength-score").textContent = data.strength_score;
    document.getElementById("progress-fill").style.width =
        `${(data.strength_score / data.max_score) * 100}%`;

    document.getElementById("entropy-value").textContent =
        `${data.entropy_bits} bits`;
    const entropyBadge = document.getElementById("entropy-rating");
    entropyBadge.textContent = data.entropy_rating;
    entropyBadge.className =
        `entropy-block__badge entropy-block__badge--${data.entropy_rating.toLowerCase()}`;

    renderChecks(data);
    renderRecommendations(data.recommendations);
    document.getElementById("report-text").textContent = data.report_text;
}

/**
 * Build the security checks list.
 * @param {Object} data - API response payload
 */
function renderChecks(data) {
    const checks = [
        { label: "Password Length", value: String(data.password_length), type: "neutral" },
        { label: "Uppercase", value: data.has_uppercase ? "Yes" : "No", type: data.has_uppercase ? "pass" : "fail" },
        { label: "Lowercase", value: data.has_lowercase ? "Yes" : "No", type: data.has_lowercase ? "pass" : "fail" },
        { label: "Numbers", value: data.has_digits ? "Yes" : "No", type: data.has_digits ? "pass" : "fail" },
        { label: "Special Chars", value: data.has_special ? "Yes" : "No", type: data.has_special ? "pass" : "fail" },
        { label: "Repeated Chars", value: data.has_repeated_chars ? "Yes" : "No", type: data.has_repeated_chars ? "warn" : "pass" },
        { label: "Sequential Data", value: data.has_sequential ? "Yes" : "No", type: data.has_sequential ? "warn" : "pass" },
        { label: "Common Password", value: data.is_common ? "Yes" : "No", type: data.is_common ? "fail" : "pass" },
    ];

    const list = document.getElementById("checks-list");
    list.innerHTML = checks
        .map(
            (check) => `
            <li>
                <span class="check-label">${check.label}</span>
                <span class="check-value check-value--${check.type}">${check.value}</span>
            </li>`
        )
        .join("");
}

/**
 * Build the recommendations list.
 * @param {string[]} recommendations
 */
function renderRecommendations(recommendations) {
    const list = document.getElementById("recommendations-list");
    const isNone = recommendations.length === 1 && recommendations[0] === "None";

    list.innerHTML = recommendations
        .map((rec) => {
            const cls = isNone ? "recommendation--none" : "";
            return `<li class="${cls}">${rec}</li>`;
        })
        .join("");
}

function showError(message) {
    errorMessage.textContent = message;
    errorMessage.classList.remove("hidden");
}

function hideError() {
    errorMessage.classList.add("hidden");
}

function setLoading(loading) {
    analyzeBtn.disabled = loading;
    analyzeBtn.classList.toggle("btn--loading", loading);
    analyzeBtn.textContent = loading ? "" : "Analyze Password";
}
