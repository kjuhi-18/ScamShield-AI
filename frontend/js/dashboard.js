const API = "http://127.0.0.1:8000";
const AUTH_TOKEN = sessionStorage.getItem("scamshield_access_token");
if (!AUTH_TOKEN) window.location.replace("auth.html");

async function apiFetch(url, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Authorization", `Bearer ${AUTH_TOKEN}`);
    const response = await fetch(url, { ...options, headers });
    if (response.status === 401) {
        sessionStorage.removeItem("scamshield_access_token");
        sessionStorage.removeItem("scamshield_user");
        window.location.replace("auth.html");
        throw new Error("Your session expired. Please sign in again.");
    }
    return response;
}

let records = [];
let selectedScanId = null;
try {
    const sessionUser = JSON.parse(sessionStorage.getItem("scamshield_user") || "null");
    if (sessionUser?.role === "admin") {
        const adminLink = document.getElementById("adminLink");
        if (adminLink) adminLink.style.display = "inline-flex";
    }
} catch (_) { /* Ignore malformed cached profile; API remains authoritative. */ }

document.getElementById("date").textContent =
    new Date().toLocaleDateString(undefined, {
        day: "2-digit", month: "short", year: "numeric"
    });

function safe(value) {
    return String(value ?? "").replace(/[&<>"']/g, c => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;",
        '"': "&quot;", "'": "&#039;"
    }[c]));
}

function output(id, message, state = "") {
    const element = document.getElementById(id);
    element.className = "output " + state;
    element.textContent = message;
}

function normalizeRecord(record) {
    const score = record.score ?? null;
    const createdAt = record.created_at || record.timestamp || null;

    return {
        id: String(record.id),
        input: record.input_text ?? record.input ?? "",
        type: String(record.scan_type ?? record.type ?? "").toUpperCase(),
        pred: record.prediction ?? record.pred ?? "unknown",
        model: record.model || "Not recorded",
        score,
        scoreType: record.score_type || null,
        threshold: record.threshold ?? null,
        timestamp: createdAt,
        time: createdAt
            ? new Date(createdAt).toLocaleString([], {
                day: "2-digit",
                month: "short",
                hour: "2-digit",
                minute: "2-digit"
            })
            : "Not recorded",
        risk: score === null || score === undefined
            ? "Not available"
            : `${(Number(score) * 100).toFixed(2)}%`
    };
}

async function loadHistory() {
    const response = await apiFetch(`${API}/history?limit=200&offset=0`);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(
            data.detail || data.message || "Could not load scan history."
        );
    }

    records = (data.records || []).map(normalizeRecord);
    render();
}

function showResult(id, data, type) {
    const element = document.getElementById(id);
    const prediction = String(data.prediction || "unknown");

    const lowerPrediction = prediction.toLowerCase();
    const classification = ["spam", "phishing", "malicious", "confirmed_threat"].includes(lowerPrediction)
        ? "threat"
        : ["safe", "ham", "legitimate", "no_known_threat_detected", "not_listed"].includes(lowerPrediction)
            ? "safe" : "review";
    const threat = classification === "threat";

    let score = null;
    let scoreLabel = "";

    if (type === "URL" && data.phishing_probability != null) {
        score = Number(data.phishing_probability) * 100;
        scoreLabel = "Phishing risk score";
    } else if (type === "SMS") {
        const rawScore = data.spam_probability ?? data.probability;

        if (rawScore != null && Number.isFinite(Number(rawScore))) {
            score = Number(rawScore) * 100;
            scoreLabel = "Spam risk score";
        }
    }

    let meter = "";

    if (score !== null && Number.isFinite(score)) {
        const boundedScore = Math.max(0, Math.min(100, score));

        meter = `
          <div class="meter-heading">
            <span>${scoreLabel}</span>
            <b>${boundedScore.toFixed(2)}%</b>
          </div>
          <div class="meter-track">
            <div class="meter-fill" data-score="${boundedScore}"></div>
          </div>`;
    }

    const details = `${type} ANALYSIS`;

    // Display threat-intelligence evidence separately from ML probability.
    let intelligence = "";

    if (type === "URL") {
        const verdict = String(
            data.threat_intel_verdict || "not_checked"
        );

        const status = String(
            data.threat_intel_status || "not_checked"
        );

        const sources = Array.isArray(data.threat_intel_sources)
            ? data.threat_intel_sources
            : [];

        const sourceNames = [...new Set(
            sources
                .map(item => item && item.source)
                .filter(Boolean)
        )];

        const sourceText = sourceNames.length
            ? sourceNames.map(safe).join(", ")
            : "No matching source";

        const threatType = data.threat_type ||
            (sources.find(
                item => item && item.threat_type
            )?.threat_type) ||
            "Not identified";

        const exactMatch = data.exact_match === true;
        const confirmed = data.confirmed_match === true;

        const domainCount = Number(data.domain_match_count || 0);

        let explanation;

        if (confirmed && exactMatch) {
            explanation =
                `A verified exact URL match was found in ${sourceText}.`;
        } else if (verdict === "needs_review") {
            explanation =
                "Related threat-intelligence evidence was found. " +
                "This is supporting evidence, not a confirmed exact URL match.";
        } else if (verdict === "not_listed") {
            explanation =
                "No exact threat-intelligence match was found. " +
                "This does not prove that the URL is safe.";
        } else {
            explanation =
                "Threat-intelligence status was not available for this scan.";
        }

        const hybrid = data.hybrid_decision && typeof data.hybrid_decision === "object"
            ? data.hybrid_decision : null;
        const hybridText = hybrid
            ? `<div class="result-description">
                <strong>HYBRID DECISION</strong><br>
                Verdict: ${safe(String(hybrid.verdict || "inconclusive").replaceAll("_", " ").toUpperCase())}<br>
                Risk level: ${safe(String(hybrid.risk_level || "unknown").toUpperCase())}<br>
                Decision source: ${safe(String(hybrid.decision_source || "deterministic"))}
                ${hybrid.llm_review?.rationale
                    ? `<br>AI evidence review: ${safe(hybrid.llm_review.rationale)}`
                    : ""}
                <br><small>${safe(hybrid.safety_note || "Automated assessment; not a guarantee of safety.")}</small>
              </div>`
            : "";

        intelligence = `
          <div class="result-meta">
            <strong>THREAT INTELLIGENCE</strong><br>
            Verdict: ${safe(verdict.replaceAll("_", " ").toUpperCase())}<br>
            Status: ${safe(status.replaceAll("_", " "))}<br>
            Source: ${sourceText}<br>
            Threat type: ${safe(threatType)}<br>
            Exact match: ${exactMatch ? "Yes" : "No"}
            · Verified match: ${confirmed ? "Yes" : "No"}<br>
            Related domain indicators:
            ${Number.isFinite(domainCount) ? domainCount : 0}

            <div class="result-description">
                ${safe(explanation)}
            </div>
            ${hybridText}
          </div>`;
    }

    let description;

    if (/malicious/i.test(prediction)) {
        description =
            "A verified malware threat indicator was matched. " +
            "Avoid opening or downloading from this URL.";
    } else if (/phishing/i.test(prediction)) {
        description =
            "This URL has been classified as phishing. " +
            "Do not enter credentials or sensitive information.";
    } else if (/spam/i.test(prediction)) {
        description =
            "The message has been classified as spam or suspicious.";
    } else if (
        type === "URL" &&
        data.threat_intel_verdict === "not_listed"
    ) {
        description =
            "No exact threat-intelligence match was found; " +
             "review the result as well. " +
            "An unlisted URL is not automatically safe.";
    } else if (classification === "safe") {
        description =
            "The available checks did not identify a known threat. This is not a guarantee of safety.";
    } else {
        description =
            "The result is inconclusive or requires additional review. Do not treat it as confirmed safe.";
    }

    element.className =
        "output result-card " + (classification === "threat" ? "threat" : classification === "review" ? "review" : "safe");

    element.innerHTML = `
      <div class="result-heading">
        <div class="verdict">${safe(prediction.toUpperCase())}</div>
        <span class="result-status">
            ${classification === "threat" ? "THREAT DETECTED" : classification === "safe" ? "NO KNOWN THREAT" : "REVIEW REQUIRED"}
        </span>
      </div>

      <div class="result-description">
        ${safe(description)}
      </div>

      ${meter}

      <div class="result-meta">${details}</div>

      ${intelligence}`;

    requestAnimationFrame(() => {
        const fill = element.querySelector(".meter-fill");

        if (fill) {
            fill.style.width = `${fill.dataset.score}%`;
        }
    });
}

function classifyRecord(record) {
    const verdict = String(record.pred || "unknown").toLowerCase();
    if (["spam", "phishing", "malicious", "confirmed_threat"].includes(verdict)) return "threat";
    if (["safe", "ham", "legitimate", "no_known_threat_detected", "not_listed"].includes(verdict)) return "safe";
    return "review";
}

function isThreat(record) {
    return classifyRecord(record) === "threat";
}



function render() {
    const threats = records.filter(
        x => classifyRecord(x) === "threat"
    );

    const safeRecords = records.filter(
        x => classifyRecord(x) === "safe"
    );

    const totalElement = document.getElementById("total");
    const threatsElement = document.getElementById("threats");
    const safeElement = document.getElementById("safe");

    if (totalElement) totalElement.textContent = records.length;
    if (threatsElement) threatsElement.textContent = threats.length;
    if (safeElement) safeElement.textContent = safeRecords.length;

    // Render saved PostgreSQL history.
    renderHistory();

    // The redesigned dashboard has no activity chart.
    // Do not call the removed renderActivityChart().
}



function renderHistory() {
    const search = (
        document.getElementById("historySearch")?.value || ""
    ).toLowerCase();

    const type =
        document.getElementById("typeFilter")?.value || "all";

    const result =
        document.getElementById("resultFilter")?.value || "all";

    const filtered = records.filter(record => {
        const matchesSearch =
            record.input.toLowerCase().includes(search);

        const matchesType =
            type === "all" || record.type === type;

        const classification = classifyRecord(record);

        const matchesResult =
            result === "all" ||
            (result === "threat" && classification === "threat") ||
            (result === "safe" && classification === "safe") ||
            (result === "review" && classification === "review");

        return matchesSearch && matchesType && matchesResult;
    });

    const body = document.getElementById("history");

    body.innerHTML = filtered.length
        ? filtered.map(record => `
            <tr data-scan-id="${safe(record.id)}">
                <td>${safe(
                    record.input.length > 42
                        ? record.input.slice(0, 39) + "..."
                        : record.input
                )}</td>
                <td>${safe(record.type)}</td>
                <td>${safe(record.pred.toUpperCase())}</td>
                <td>${safe(record.risk)}</td>
                <td>${safe(record.time)}</td>
                <td><button class="report-download-btn" type="button" data-download-scan-id="${safe(record.id)}" aria-label="Download PDF report for scan ${safe(record.id)}">Download PDF</button></td>
            </tr>
        `).join("")
        : `<tr><td colspan="6">No matching scans found.</td></tr>`;
}


function renderThreatDistribution() {
    const urlThreats = records.filter(
        r => r.type === "URL" &&
        /phishing|malicious/i.test(r.pred)
    ).length;

    const smsThreats = records.filter(
        r => r.type === "SMS" &&
        /spam/i.test(r.pred)
    ).length;

    const combinedThreats = records.filter(
        r => r.type === "COMBINED" && isThreat(r)
    ).length;

    const total = urlThreats + smsThreats + combinedThreats;

    // Update chart labels only when those elements exist.
    const threatTotal = document.getElementById("threatTotal");
    const urlCount = document.getElementById("urlThreatCount");
    const smsCount = document.getElementById("smsThreatCount");
    const combinedCount = document.getElementById("combinedThreatCount");

    if (threatTotal) threatTotal.textContent = total;
    if (urlCount) urlCount.textContent = urlThreats;
    if (smsCount) smsCount.textContent = smsThreats;
    if (combinedCount) combinedCount.textContent = combinedThreats;

    // The redesigned dashboard no longer requires the old chart.
    const donut = document.getElementById("threatDonut");

    if (!donut) return;

    if (!total) {
        donut.style.background = "#26342b";
        return;
    }

    const urlDegrees = (urlThreats / total) * 360;
    const smsDegrees = (smsThreats / total) * 360;
    const smsEnd = urlDegrees + smsDegrees;

    donut.style.background =
        `conic-gradient(
            #a8f078 0deg ${urlDegrees}deg,
            #d49b5e ${urlDegrees}deg ${smsEnd}deg,
            #8e9cff ${smsEnd}deg 360deg
        )`;
}


async function connect(
    formId,
    inputId,
    outputId,
    path,
    key,
    type
) {
    const form = document.getElementById(formId);
    const field = document.getElementById(inputId);
    const scanner = form.closest(".scanner");

    form.addEventListener("submit", async event => {
        event.preventDefault();

        const value = field.value.trim();

        if (!value) return;

        const button = form.querySelector("button");
        const originalText = button.textContent;

        button.disabled = true;
        button.textContent = "Scanning...";

        scanner.classList.add("scanning");

        output(
            outputId,
            "◉  Analysing input with ScamShield AI..."
        );

        try {
            const response = await apiFetch(API + path, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    [key]: value
                })
            });

            const data = await response.json();

            if (!response.ok) {
                const detail = data.detail;

                throw new Error(
                    typeof detail === "string"
                        ? detail
                        : (data.message || "Scan failed.")
                );
            }

            showResult(outputId, data, type);

            // Reload canonical PostgreSQL scan history.
            try {
                await loadHistory();
            } catch (historyError) {
                console.error(
                    "Prediction succeeded, but history refresh failed:",
                    historyError
                );

                output(
                    outputId,
                    "Scan completed, but database history could not be refreshed. Check the backend.",
                    "error"
                );
            }

        } catch (error) {
            output(
                outputId,
                error.message.includes("Failed to fetch")
                    ? "Cannot reach FastAPI. Check the backend and CORS configuration."
                    : error.message,
                "error"
            );

        } finally {
            scanner.classList.remove("scanning");
            button.disabled = false;
            button.textContent = originalText;
        }
    });
}

connect(
    "urlForm",
    "urlInput",
    "urlOutput",
    "/predict/url",
    "url",
    "URL"
);

connect(
    "smsForm",
    "smsInput",
    "smsOutput",
    "/predict/text",
    "message",
    "SMS"
);


// Combined Smart Scanner
function renderCombinedResult(data) {
    const element = document.getElementById("combinedOutput");
    const risk = String(data.overall_risk || "inconclusive").toLowerCase();
    const verdict = String(data.overall_verdict || "unable_to_determine");
    const text = data.text_analysis || {};
    const reasons = Array.isArray(data.risk_reasons) ? data.risk_reasons : [];
    const recommendations = Array.isArray(data.recommendations) ? data.recommendations : [];
    const limitations = Array.isArray(data.limitations) ? data.limitations : [];
    const urls = Array.isArray(data.url_results) ? data.url_results : [];

    const spamScore = text.spam_probability == null
        ? "Not available"
        : `${(Number(text.spam_probability) * 100).toFixed(2)}%`;

    const urlCards = urls.length ? urls.map((item, index) => {
        const prediction = String(item.prediction || "inconclusive");
        const sources = Array.isArray(item.threat_intel_sources)
            ? item.threat_intel_sources
            : [];

        const sourceNames = [...new Set(
            sources.map(x => x && x.source).filter(Boolean)
        )];

        const intelStatus = String(
            item.threat_intel_status || "not_checked"
        ).replaceAll("_", " ");

        const intelVerdict = String(
            item.threat_intel_verdict || "not_checked"
        ).replaceAll("_", " ");

        const probability = item.phishing_probability == null
            ? "Not available"
            : `${(Number(item.phishing_probability) * 100).toFixed(2)}%`;

        return `
          <article class="combined-url">
            <div class="combined-muted">EXTRACTED URL ${index + 1}</div>
            <div class="url-value">${safe(item.url || "")}</div>
            <div class="url-verdict">${safe(prediction.toUpperCase())}</div>

            <div class="combined-metrics">
              <div class="combined-metric">
                <small>PHISHING RISK SCORE</small>
                <b>${safe(probability)}</b>
              </div>

              <div class="combined-metric">
                <small>THREAT INTELLIGENCE</small>
                <b>${safe(intelVerdict.toUpperCase())}</b>
              </div>

              <div class="combined-metric">
                <small>EXACT VERIFIED MATCH</small>
                <b>${item.confirmed_match === true ? "YES" : "NO"}</b>
              </div>
            </div>

            <p class="combined-muted">
              Status: ${safe(intelStatus)}
              · Sources: ${safe(sourceNames.join(", ") || "None")}
              · Related domain indicators: ${Number(item.domain_match_count || 0)}
            </p>

            ${item.threat_type
                ? `<span class="combined-tag">${safe(item.threat_type)}</span>`
                : ""}

            ${item.error
                ? `<p class="combined-muted">${safe(item.error)}</p>`
                : ""}
          </article>`;
    }).join("") : '<p class="combined-muted">No URLs were extracted from this message.</p>';

    element.className = `output result-card combined-report ${risk}`;

    element.innerHTML = `
      <section class="combined-summary ${safe(risk)}">
        <div class="risk-label">OVERALL SECURITY ASSESSMENT</div>
        <h3>${safe(risk.toUpperCase())} RISK</h3>
        <p>${safe(verdict.replaceAll("_", " ").toUpperCase())}</p>

        <div class="combined-metrics">
          <div class="combined-metric">
            <small>TEXT CLASSIFICATION</small>
            <b>${safe(String(text.prediction || "unknown").toUpperCase())}</b>
          </div>

          <div class="combined-metric">
            <small>SPAM RISK SCORE</small>
            <b>${safe(spamScore)}</b>
          </div>

          <div class="combined-metric">
            <small>EXTRACTED URLS</small>
            <b>${Number(data.extracted_url_count || 0)}</b>
          </div>

          <div class="combined-metric">
            
            <b>${safe(text.model || "Not available")}</b>
          </div>
        </div>
      </section>

      <section class="combined-section">
        <h3>Message analysis</h3>
        <p class="combined-muted">${safe(data.message || "")}</p>
        
        <span class="combined-tag">
          TEXT RESULT: ${safe(String(text.prediction || "unknown").toUpperCase())}
        </span>
      </section>

      <section class="combined-section">
        <h3>Extracted URL analysis (${urls.length})</h3>
        ${urlCards}
      </section>

      <section class="combined-section">
        <h3>Why this result?</h3>
        ${reasons.length
            ? `<ul>${reasons.map(x => `<li>${safe(x)}</li>`).join("")}</ul>`
            : '<p class="combined-muted">No specific risk reasons were returned.</p>'}
      </section>

      <section class="combined-section">
        <h3>Recommended actions</h3>
        ${recommendations.length
            ? `<ul>${recommendations.map(x => `<li>${safe(x)}</li>`).join("")}</ul>`
            : '<p class="combined-muted">No recommendations returned.</p>'}
      </section>

      <section class="combined-section">
        <h3>Important limitations</h3>
        ${limitations.length
            ? `<ul>${limitations.map(x => `<li>${safe(x)}</li>`).join("")}</ul>`
            : '<p class="combined-muted">Automated results are not a guarantee of safety.</p>'}
      </section>`;
}

const combinedForm = document.getElementById("combinedForm");

if (combinedForm) {
    combinedForm.addEventListener("submit", async event => {
        event.preventDefault();

        const field = document.getElementById("combinedInput");
        const button = combinedForm.querySelector("button");
        const scanner = combinedForm.closest(".scanner");
        const value = field.value.trim();

        if (!value) return;

        const originalText = button.textContent;

        button.disabled = true;
        button.textContent = "Scanning...";
        scanner.classList.add("scanning");

        output(
            "combinedOutput",
            "◉ Analysing message text and extracted URLs..."
        );

        try {
            const response = await apiFetch(`${API}/predict/combined`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    message: value
                })
            });

            const data = await response.json();

            if (!response.ok) {
                const detail = data.detail;

                throw new Error(
                    typeof detail === "string"
                        ? detail
                        : (data.message || "Combined scan failed.")
                );
            }

            renderCombinedResult(data);

            try {
                await loadHistory();
            } catch (historyError) {
                console.error(
                    "Combined scan succeeded, but history refresh failed:",
                    historyError
                );
            }

        } catch (error) {
            output(
                "combinedOutput",
                error.message.includes("Failed to fetch")
                    ? "Cannot reach FastAPI. Check that the backend is running and CORS is configured."
                    : error.message,
                "error"
            );

        } finally {
            scanner.classList.remove("scanning");
            button.disabled = false;
            button.textContent = originalText;
        }
    });
}


// Clear history
document.getElementById("clear").onclick = async () => {
    if (!records.length) return;

    if (!confirm("Delete all scan history from the database?")) {
        return;
    }

    try {
        const results = await Promise.all(
            records.map(record =>
                apiFetch(
                    `${API}/history/${encodeURIComponent(record.id)}`,
                    { method: "DELETE" }
                )
            )
        );

        const failed = results.find(
            response => !response.ok
        );

        if (failed) {
            throw new Error(
                "Some records could not be deleted. Refreshing database history."
            );
        }

        await loadHistory();

    } catch (error) {
        alert(error.message);

        try {
            await loadHistory();
        } catch (loadError) {
            console.error(
                "Could not reload history:",
                loadError
            );
        }
    }
};

document.getElementById("menu").onclick = () =>
    document.getElementById("sidebar").classList.toggle("open");

document.querySelectorAll(".sidebar nav a").forEach(link => {
    link.onclick = () =>
        document.getElementById("sidebar").classList.remove("open");
});

document.getElementById("historySearch")
    .addEventListener("input", renderHistory);

document.getElementById("typeFilter")
    .addEventListener("change", renderHistory);

document.getElementById("resultFilter")
    .addEventListener("change", renderHistory);

const scanModal = document.getElementById("scanModal");

function closeScanModal() {
    scanModal.classList.remove("active");
    selectedScanId = null;
}

function openScanModal(id) {
    const record = records.find(
        x => String(x.id) === String(id)
    );

    if (!record) return;

    selectedScanId = String(id);

    const classification = classifyRecord(record);
    const statusLabel = classification === "threat" ? "THREAT DETECTED" :
        classification === "safe" ? "SAFE RESULT" : "REVIEW REQUIRED";

    document.getElementById("modalVerdict").textContent =
        record.pred.toUpperCase() + ` · ${statusLabel}`;

    document.getElementById("modalVerdict").className =
        "modal-verdict" + (classification === "threat" ? " threat" : classification === "review" ? " review" : "");

    document.getElementById("modalInput").textContent =
        record.input;

    document.getElementById("modalType").textContent =
        record.type;

    document.getElementById("modalScore").textContent =
        record.score != null &&
        Number.isFinite(Number(record.score))
            ? `${(Number(record.score) * 100).toFixed(2)}%`
            : "Not available";

    document.getElementById("modalTime").textContent =
        record.timestamp
            ? new Date(record.timestamp).toLocaleString()
            : record.time;

    scanModal.classList.add("active");
}

document.getElementById("history").addEventListener(
    "click",
    event => {
        const downloadButton = event.target.closest("[data-download-scan-id]");
        if (downloadButton) {
            event.stopPropagation();
            downloadScanReport(downloadButton.dataset.downloadScanId, downloadButton);
            return;
        }

        const row = event.target.closest("tr[data-scan-id]");
        if (row) openScanModal(row.dataset.scanId);
    }
);

document.getElementById("closeModal").onclick =
    closeScanModal;

document.getElementById("closeModalBottom").onclick =
    closeScanModal;

scanModal.addEventListener("click", event => {
    if (event.target === scanModal) {
        closeScanModal();
    }
});

document.addEventListener("keydown", event => {
    if (event.key === "Escape") {
        closeScanModal();
    }
});

document.getElementById("deleteScan").onclick = async () => {
    if (!selectedScanId) return;

    if (!confirm("Delete this scan from database history?")) {
        return;
    }

    try {
        const response = await apiFetch(
            `${API}/history/${encodeURIComponent(selectedScanId)}`,
            { method: "DELETE" }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.detail || "Could not delete scan."
            );
        }

        closeScanModal();
        await loadHistory();

    } catch (error) {
        alert(error.message);
    }
};

loadHistory().catch(error => {
    console.error(
        "Could not load PostgreSQL scan history:",
        error
    );

    output(
        "urlOutput",
        "Could not load database history. Check that FastAPI and PostgreSQL are running.",
        "error"
    );
});

// --------------------------------------------------
// BOUNDED AUTONOMOUS URL INVESTIGATOR (POST /investigate/url)
// --------------------------------------------------

function renderInvestigationReport(container, data) {
    const assessment = data.assessment || {};
    const verdict = String(assessment.verdict || "inconclusive");
    const riskLevel = String(assessment.risk_level || "unknown");
    const execSummary = data.execution_summary || {};
    const model = data.model_analysis || null;
    const trace = Array.isArray(data.decision_trace) ? data.decision_trace : [];
    const evidence = Array.isArray(data.evidence) ? data.evidence : [];
    const signals = Array.isArray(assessment.supporting_signals) ? assessment.supporting_signals : [];
    const limitations = Array.isArray(data.limitations) ? data.limitations : [];

    const verdictLabels = {
        confirmed_malicious: "Confirmed Malicious",
        suspicious: "Suspicious",
        needs_review: "Needs Review",
        no_known_threat_detected: "No Known Threat Detected",
        inconclusive: "Inconclusive",
    };
    const verdictClasses = {
        confirmed_malicious: "high",
        suspicious: "moderate",
        needs_review: "moderate",
        no_known_threat_detected: "low",
        inconclusive: "inconclusive",
    };

    const label = verdictLabels[verdict] || verdict;
    const cls = verdictClasses[verdict] || "inconclusive";

    const evidenceItems = evidence.map(item => {
        const toolName = safe(item.tool || "unknown");
        const status = safe(item.status || "unknown");
        const innerStatus = item.result && item.result.status ? ` (${safe(item.result.status)})` : "";
        const msg = item.error
            ? safe(item.error)
            : (item.result && item.result.message ? safe(item.result.message) : "");
        return `<li><b>${toolName}</b> <span class="combined-tag">${status}${innerStatus}</span>${msg ? `<div class="combined-muted">${msg}</div>` : ""}</li>`;
    }).join("");

    const traceItems = trace.map(step => {
        const tool = step.selected_tool ? safe(step.selected_tool) : "finish";
        const mode = safe(step.planner_mode || "deterministic");
        const status = safe(step.execution_status || "");
        const changed = step.assessment_changed ? " · assessment updated" : "";
        const reason = safe(step.reason || "");
        return `<li><b>#${safe(step.iteration)} ${tool}</b> <span class="combined-tag">${status}</span> <span class="combined-tag">${mode}</span><div class="combined-muted">${reason}${changed}</div></li>`;
    }).join("");

    const signalItems = signals.map(s => `<li>${safe(s)}</li>`).join("");
    const limitItems = limitations.map(l => `<li>${safe(l)}</li>`).join("");

    const mlBlock = "";

    container.className = "output";
    container.innerHTML = `
        <div class="combined-report">
            <div class="combined-summary ${cls}">
                <div class="risk-label">RISK: ${safe(riskLevel).toUpperCase()} · STATUS: ${safe(data.investigation_status || "completed").toUpperCase()}</div>
                <h3>${safe(label)}</h3>
                <p>Stop reason: <b>${safe(data.stop_reason || "unknown")}</b> · </p>
                ${mlBlock}
                <div class="combined-metrics">
                    <div class="combined-metric"><small>TOOLS OK</small><b>${safe(execSummary.successful_tool_count ?? 0)}</b></div>
                    <div class="combined-metric"><small>TOOLS FAILED</small><b>${safe(execSummary.failed_tool_count ?? 0)}</b></div>
                    <div class="combined-metric"><small>EVIDENCE</small><b>${safe(execSummary.total_evidence_count ?? evidence.length)}</b></div>
                    <div class="combined-metric"><small>DURATION</small><b>${safe(data.duration_ms ?? 0)} ms</b></div>
                </div>
            </div>
            ${signalItems ? `<div class="combined-section"><h3>Supporting signals</h3><ul>${signalItems}</ul></div>` : ""}
            <div class="combined-section"><h3>Tool evidence</h3><ul>${evidenceItems || "<li>No evidence recorded.</li>"}</ul></div>
            <div class="combined-section"><h3>Decision trace</h3><ul>${traceItems || "<li>No decision steps recorded.</li>"}</ul></div>
            <div class="combined-section"><h3>Limitations &amp; unavailable checks</h3><ul>${limitItems || "<li>None recorded.</li>"}</ul></div>
        </div>
    `;
}

const investigateForm = document.getElementById("investigateForm");
if (investigateForm) {
    investigateForm.addEventListener("submit", async event => {
        event.preventDefault();
        const inputEl = document.getElementById("investigateInput");
        const outputEl = document.getElementById("investigateOutput");
        const submitBtn = investigateForm.querySelector("button[type='submit']");
        const url = inputEl.value.trim();
        if (!url) return;

        submitBtn.disabled = true;
        output("investigateOutput", "Running bounded autonomous investigation (no website content fetched)...", "");

        try {
            const response = await apiFetch(`${API}/investigate/url`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url })
            });
            const data = await response.json();
            if (!response.ok) {
                throw new Error(data.detail || data.message || "Investigation failed.");
            }
            renderInvestigationReport(outputEl, data);
            await loadHistory();
        } catch (error) {
            output("investigateOutput", error.message || "Could not complete URL investigation.", "error");
        } finally {
            submitBtn.disabled = false;
        }
    });
}

const logoutButton = document.getElementById("logoutButton");
if (logoutButton) {
    logoutButton.addEventListener("click", () => {
        sessionStorage.removeItem("scamshield_access_token");
        sessionStorage.removeItem("scamshield_user");
        window.location.replace("auth.html");
    });
}


// Download a server-generated PDF report using the authenticated session.
async function downloadScanReport(scanId, button = null) {
    if (!scanId) return;
    if (button) button.disabled = true;

    const modalButton = document.getElementById("downloadScanReport");
    if (modalButton) modalButton.disabled = true;

    try {
        const response = await apiFetch(
            `${API}/reports/scans/${encodeURIComponent(scanId)}.pdf`
        );
        if (!response.ok) {
            const data = await response.json().catch(() => ({}));
            throw new Error(data.detail || "Could not generate PDF report.");
        }

        const blob = await response.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `scamshield-scan-${scanId}.pdf`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
        alert(error.message || "Could not download the PDF report.");
    } finally {
        if (button) button.disabled = false;
        if (modalButton) modalButton.disabled = false;
    }
}

const downloadReportButton = document.getElementById("downloadScanReport");
if (downloadReportButton) {
    downloadReportButton.addEventListener("click", () => {
        if (selectedScanId) downloadScanReport(selectedScanId, downloadReportButton);
    });
}

// Three simple scan modes; the internal investigation workflow is not a fourth input.
const modeTabs = Array.from(document.querySelectorAll("[data-scan-mode]"));
function activateScanMode(mode) {
  modeTabs.forEach(tab => {
    const active = tab.dataset.scanMode === mode;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll("[data-scan-panel]").forEach(panel => {
    panel.hidden = panel.dataset.scanPanel !== mode;
  });
}
modeTabs.forEach(tab => tab.addEventListener("click", () => activateScanMode(tab.dataset.scanMode)));
document.querySelectorAll(".new-scan-link, .new-scan-cta, .welcome .cta").forEach(link => {
  link.addEventListener("click", event => {
    event.preventDefault();
    activateScanMode("text");
    document.getElementById("scanner-workspace")?.scrollIntoView({behavior:"smooth",block:"start"});
    history.replaceState(null,"","#scanner-workspace");
    setTimeout(() => document.getElementById("smsInput")?.focus({preventScroll:true}),300);
    document.getElementById("sidebar")?.classList.remove("open");
  });
});
document.querySelectorAll(".sidebar nav a").forEach(link => {
  link.addEventListener("click", () => document.getElementById("sidebar")?.classList.remove("open"));
});
try {
  const account = JSON.parse(sessionStorage.getItem("scamshield_user") || "null");
  if (account?.display_name) {
    const profile = document.getElementById("sidebarUser");
    if (profile) profile.innerHTML = `${safe(account.display_name)}<small>${safe(account.role || "user")} account</small>`;
  }
  if (account?.role === "admin") {
    const adminLink = document.getElementById("adminLink");
    if (adminLink) adminLink.style.display = "block";
  }
} catch {}
