const API = "http://127.0.0.1:8000";
let records = [];
let selectedScanId = null;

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
                day: "2-digit", month: "short",
                hour: "2-digit", minute: "2-digit"
            })
            : "Not recorded",
        risk: score === null || score === undefined
            ? "Not available"
            : `${(Number(score) * 100).toFixed(2)}%`
    };
}

async function loadHistory() {
    const response = await fetch(`${API}/history?limit=200&offset=0`);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.detail || data.message || "Could not load scan history.");
    }

    records = (data.records || []).map(normalizeRecord);
    render();
}

function showResult(id, data, type) {
    const element = document.getElementById(id);
    const prediction = String(data.prediction || "unknown");
    const threat = /spam|phishing/i.test(prediction);

    let score = null;
    let scoreLabel = "";

    if (type === "URL" && data.phishing_probability != null) {
        score = Number(data.phishing_probability) * 100;
        scoreLabel = "Phishing model score";
    } else if (type === "SMS") {
        const rawScore = data.spam_probability ?? data.probability;
        if (rawScore != null && Number.isFinite(Number(rawScore))) {
            score = Number(rawScore) * 100;
            scoreLabel = "Spam model score";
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

    const details = [
        `${type} ANALYSIS`,
        data.model ? `MODEL: ${safe(data.model).toUpperCase()}` : "",
        type === "URL" && data.threshold != null
            ? `THRESHOLD: ${Number(data.threshold).toFixed(4)}` : ""
    ].filter(Boolean).join(" · ");

    element.className = "output result-card " + (threat ? "threat" : "safe");
    element.innerHTML = `
      <div class="result-heading">
        <div class="verdict">${safe(prediction.toUpperCase())}</div>
        <span class="result-status">${threat ? "THREAT DETECTED" : "SAFE RESULT"}</span>
      </div>
      <div class="result-description">
        ${threat
            ? "The detection model has flagged this input as suspicious."
            : "No threat classification was returned for this input."}
      </div>
      ${meter}
      <div class="result-meta">${details}</div>`;

    requestAnimationFrame(() => {
        const fill = element.querySelector(".meter-fill");
        if (fill) fill.style.width = `${fill.dataset.score}%`;
    });
}

function isThreat(record) {
    return /spam|phishing/i.test(String(record.pred));
}

function render() {
    const threats = records.filter(isThreat);
    const safeRecords = records.filter(x => !isThreat(x));

    document.getElementById("total").textContent = records.length;
    document.getElementById("threats").textContent = threats.length;
    document.getElementById("safe").textContent = safeRecords.length;

    renderHistory();
    renderActivityChart();
    renderThreatDistribution();
}

function renderHistory() {
    const search = (document.getElementById("historySearch")?.value || "").toLowerCase();
    const type = document.getElementById("typeFilter")?.value || "all";
    const result = document.getElementById("resultFilter")?.value || "all";

    const filtered = records.filter(record => {
        const matchesSearch = record.input.toLowerCase().includes(search);
        const matchesType = type === "all" || record.type === type;
        const threat = isThreat(record);
        const matchesResult = result === "all" ||
            (result === "threat" && threat) ||
            (result === "safe" && !threat);
        return matchesSearch && matchesType && matchesResult;
    });

    const body = document.getElementById("history");
    body.innerHTML = filtered.length
        ? filtered.map(record => `
            <tr data-scan-id="${safe(record.id)}">
                <td>${safe(record.input.length > 42
            ? record.input.slice(0, 39) + "..." : record.input)}</td>
                <td>${safe(record.type)}</td>
                <td>${safe(record.pred.toUpperCase())}</td>
                <td>${safe(record.risk)}</td>
                <td>${safe(record.time)}</td>
            </tr>`).join("")
        : `<tr><td colspan="5">No matching scans found.</td></tr>`;
}

function renderActivityChart() {
    const bars = document.getElementById("activityBars");
    const days = document.getElementById("activityDays");
    if (!bars || !days) return;

    const labels = [];
    for (let i = 6; i >= 0; i--) {
        const date = new Date();
        date.setHours(0, 0, 0, 0);
        date.setDate(date.getDate() - i);
        labels.push(date);
    }

    const counts = labels.map(date => {
        const dayRecords = records.filter(record => {
            if (!record.timestamp) return false;
            const d = new Date(record.timestamp);
            return !Number.isNaN(d.getTime()) && d.toDateString() === date.toDateString();
        });
        return {
            safe: dayRecords.filter(x => !isThreat(x)).length,
            threat: dayRecords.filter(isThreat).length
        };
    });

    const max = Math.max(5, ...counts.map(x => x.safe + x.threat));
    bars.innerHTML = counts.map(item => {
        const safeHeight = item.safe ? Math.max(4, item.safe / max * 100) : 0;
        const threatHeight = item.threat ? Math.max(4, item.threat / max * 100) : 0;
        return `
            <div class="bar-group">
                <div class="bar safe" title="Safe: ${item.safe}" style="height:${safeHeight}%"></div>
                <div class="bar threat" title="Threats: ${item.threat}" style="height:${threatHeight}%"></div>
            </div>`;
    }).join("");

    days.innerHTML = labels.map(date =>
        `<span>${date.toLocaleDateString("en", { weekday: "short" }).toUpperCase()}</span>`
    ).join("");
}

function renderThreatDistribution() {
    const urlThreats = records.filter(r => r.type === "URL" && /phishing/i.test(r.pred)).length;
    const smsThreats = records.filter(r => r.type === "SMS" && /spam/i.test(r.pred)).length;
    const total = urlThreats + smsThreats;

    document.getElementById("threatTotal").textContent = total;
    document.getElementById("urlThreatCount").textContent = urlThreats;
    document.getElementById("smsThreatCount").textContent = smsThreats;

    const donut = document.getElementById("threatDonut");
    if (!total) {
        donut.style.background = "#26342b";
        return;
    }
    const degrees = (urlThreats / total) * 360;
    donut.style.background = `conic-gradient(#a8f078 0deg ${degrees}deg, #d49b5e ${degrees}deg 360deg)`;
}

async function connect(formId, inputId, outputId, path, key, type) {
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
        output(outputId, "◉  Analysing input with ScamShield AI...");

        try {
            const response = await fetch(API + path, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ [key]: value })
            });
            const data = await response.json();
            if (!response.ok) {
                const detail = data.detail;
                throw new Error(typeof detail === "string"
                    ? detail : (data.message || "Scan failed."));
            }

            showResult(outputId, data, type);

            // Prediction endpoints now persist successful scans in PostgreSQL.
            // Reload the canonical database history instead of writing localStorage.
            try {
                await loadHistory();
            } catch (historyError) {
                console.error("Prediction succeeded, but history refresh failed:", historyError);
                output(outputId, "Scan completed, but database history could not be refreshed. Check the backend.", "error");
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

connect("urlForm", "urlInput", "urlOutput", "/predict/url", "url", "URL");
connect("smsForm", "smsInput", "smsOutput", "/predict/text", "message", "SMS");

document.getElementById("clear").onclick = async () => {
    if (!records.length) return;
    if (!confirm("Delete all scan history from the database?")) return;

    try {
        // The current backend exposes per-record deletion, so delete each record.
        const results = await Promise.all(records.map(record =>
            fetch(`${API}/history/${encodeURIComponent(record.id)}`, { method: "DELETE" })
        ));
        const failed = results.find(response => !response.ok);
        if (failed) throw new Error("Some records could not be deleted. Refreshing database history.");
        await loadHistory();
    } catch (error) {
        alert(error.message);
        try { await loadHistory(); } catch (loadError) {
            console.error("Could not reload history:", loadError);
        }
    }
};

document.getElementById("menu").onclick = () =>
    document.getElementById("sidebar").classList.toggle("open");

document.querySelectorAll(".sidebar nav a").forEach(link => {
    link.onclick = () => document.getElementById("sidebar").classList.remove("open");
});

document.getElementById("historySearch").addEventListener("input", renderHistory);
document.getElementById("typeFilter").addEventListener("change", renderHistory);
document.getElementById("resultFilter").addEventListener("change", renderHistory);

const scanModal = document.getElementById("scanModal");

function closeScanModal() {
    scanModal.classList.remove("active");
    selectedScanId = null;
}

function openScanModal(id) {
    const record = records.find(x => String(x.id) === String(id));
    if (!record) return;

    selectedScanId = String(id);
    const threat = isThreat(record);

    document.getElementById("modalVerdict").textContent =
        record.pred.toUpperCase() + (threat ? " · THREAT DETECTED" : " · SAFE RESULT");
    document.getElementById("modalVerdict").className =
        "modal-verdict" + (threat ? " threat" : "");

    document.getElementById("modalInput").textContent = record.input;
    document.getElementById("modalType").textContent = record.type;
    document.getElementById("modalModel").textContent = record.model || "Not recorded";

    document.getElementById("modalScore").textContent =
        record.score != null && Number.isFinite(Number(record.score))
            ? `${(Number(record.score) * 100).toFixed(2)}%`
            : "Not available";

    document.getElementById("modalTime").textContent =
        record.timestamp ? new Date(record.timestamp).toLocaleString() : record.time;

    scanModal.classList.add("active");
}

document.getElementById("history").addEventListener("click", event => {
    const row = event.target.closest("tr[data-scan-id]");
    if (row) openScanModal(row.dataset.scanId);
});

document.getElementById("closeModal").onclick = closeScanModal;
document.getElementById("closeModalBottom").onclick = closeScanModal;
scanModal.addEventListener("click", event => {
    if (event.target === scanModal) closeScanModal();
});
document.addEventListener("keydown", event => {
    if (event.key === "Escape") closeScanModal();
});

document.getElementById("deleteScan").onclick = async () => {
    if (!selectedScanId) return;
    if (!confirm("Delete this scan from database history?")) return;

    try {
        const response = await fetch(`${API}/history/${encodeURIComponent(selectedScanId)}`, {
            method: "DELETE"
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Could not delete scan.");

        closeScanModal();
        await loadHistory();
    } catch (error) {
        alert(error.message);
    }
};

loadHistory().catch(error => {
    console.error("Could not load PostgreSQL scan history:", error);
    output("urlOutput", "Could not load database history. Check that FastAPI and PostgreSQL are running.", "error");
});