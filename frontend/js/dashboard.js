
const API = "http://127.0.0.1:8000";
const STORAGE_KEY = "scamshield_scan_history";

let records = [];

try {
    records = JSON.parse(
        localStorage.getItem(STORAGE_KEY) || "[]"
    );

    if (!Array.isArray(records)) records = [];
} catch {
    records = [];
}

function saveHistory() {
    try {
        localStorage.setItem(
            STORAGE_KEY,
            JSON.stringify(records)
        );
    } catch (error) {
        console.error("Could not save scan history:", error);
    }
}
document.getElementById("date").textContent =
    new Date().toLocaleDateString(undefined, {
        day: "2-digit",
        month: "short",
        year: "numeric"
    });

function safe(value) {
    return String(value).replace(/[&<>"']/g, c => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    }[c]));
}

function output(id, message, state = "") {
    const element = document.getElementById(id);
    element.className = "output " + state;
    element.textContent = message;
}

function showResult(id, data, type) {
    const element = document.getElementById(id);
    const prediction = String(data.prediction || "unknown");
    const threat = /spam|phishing/i.test(prediction);

    let score = null;
    let scoreLabel = "";

    if (type === "URL" && Number.isFinite(Number(data.phishing_probability))) {
        score = Number(data.phishing_probability) * 100;
        scoreLabel = "Phishing model score";
    }

    if (type === "SMS") {
        const rawScore = data.spam_probability ?? data.probability;

        if (rawScore !== undefined && rawScore !== null &&
            Number.isFinite(Number(rawScore))) {
            score = Number(rawScore) * 100;
            scoreLabel = "Spam model score";
        }
    }

    const safeResult = !threat;
    const status = safeResult ? "SAFE RESULT" : "THREAT DETECTED";

    let meter = "";

    if (score !== null) {
        const boundedScore = Math.max(0, Math.min(100, score));

        meter = `
      <div class="meter-heading">
        <span>${scoreLabel}</span>
        <b>${boundedScore.toFixed(2)}%</b>
      </div>
      <div class="meter-track">
        <div class="meter-fill" data-score="${boundedScore}"></div>
      </div>
    `;
    }

    const details = [
        type + " ANALYSIS",
        data.model ? "MODEL: " + safe(data.model).toUpperCase() : "",
        type === "URL" && data.threshold !== undefined
            ? "THRESHOLD: " + Number(data.threshold).toFixed(4)
            : ""
    ].filter(Boolean).join("  ·  ");

    element.className = "output result-card " +
        (safeResult ? "safe" : "threat");

    element.innerHTML = `
    <div class="result-heading">
      <div class="verdict">${safe(prediction.toUpperCase())}</div>
      <span class="result-status">${status}</span>
    </div>
    <div class="result-description">
      ${safeResult
            ? "No threat classification was returned for this input."
            : "The detection model has flagged this input as suspicious."}
    </div>
    ${meter}
    <div class="result-meta">${details}</div>
  `;

    // Animate the meter after the result card is rendered.
    requestAnimationFrame(() => {
        const fill = element.querySelector(".meter-fill");
        if (fill) {
            fill.style.width = fill.dataset.score + "%";
        }
    });
}

function render() {
    const threats = records.filter(x =>
        /spam|phishing/i.test(x.pred)
    );

    const safeRecords = records.filter(x =>
        /ham|legitimate|safe/i.test(x.pred)
    );

    document.getElementById("total").textContent = records.length;
    document.getElementById("threats").textContent = threats.length;
    document.getElementById("safe").textContent = safeRecords.length;

    renderHistory();
    renderActivityChart();
    renderThreatDistribution();
}

function renderHistory() {
    const search = (
        document.getElementById("historySearch")?.value || ""
    ).toLowerCase();

    const type = document.getElementById("typeFilter")?.value || "all";
    const result = document.getElementById("resultFilter")?.value || "all";

    const filtered = records.filter(record => {
        const matchesSearch = record.input.toLowerCase().includes(search);
        const matchesType = type === "all" || record.type === type;

        const isThreat = /spam|phishing/i.test(record.pred);

        const matchesResult =
            result === "all" ||
            (result === "threat" && isThreat) ||
            (result === "safe" && !isThreat);

        return matchesSearch && matchesType && matchesResult;
    });

    const body = document.getElementById("history");

    body.innerHTML = filtered.length
        ? filtered.map(record => `
            <tr data-scan-id="${safe(record.id || "")}">
                <td>${safe(record.input.length > 42
            ? record.input.slice(0, 39) + "..."
            : record.input)}</td>
                <td>${safe(record.type)}</td>
                <td>${safe(record.pred.toUpperCase())}</td>
                <td>${safe(record.risk)}</td>
                <td>${safe(record.time || "—")}</td>
            </tr>
        `).join("")
        : `<tr><td colspan="5">No matching scans found.</td></tr>`;
}


function renderActivityChart() {
    const bars = document.getElementById("activityBars");
    const days = document.getElementById("activityDays");

    if (!bars || !days) return;

    const labels = [];

    for (let i = 6; i >= 0; i--) {
        const date = new Date();
        date.setDate(date.getDate() - i);
        labels.push(date);
    }

    const counts = labels.map(date => {
        const key = date.toDateString();

        const dayRecords = records.filter(record =>
            new Date(record.timestamp).toDateString() === key
        );

        return {
            safe: dayRecords.filter(x =>
                !/spam|phishing/i.test(x.pred)
            ).length,
            threat: dayRecords.filter(x =>
                /spam|phishing/i.test(x.pred)
            ).length
        };
    });

    const max = Math.max(
        5,
        ...counts.map(x => x.safe + x.threat)
    );

    bars.innerHTML = counts.map(item => {
        const safeHeight = item.safe === 0
            ? 0
            : Math.max(4, item.safe / max * 100);

        const threatHeight = item.threat === 0
            ? 0
            : Math.max(4, item.threat / max * 100);

        return `
            <div class="bar-group">
                <div class="bar safe"
                     title="Safe: ${item.safe}"
                     style="height:${safeHeight}%"></div>
                <div class="bar threat"
                     title="Threats: ${item.threat}"
                     style="height:${threatHeight}%"></div>
            </div>
        `;
    }).join("");

    days.innerHTML = labels.map(date =>
        `<span>${date.toLocaleDateString("en", {
            weekday: "short"
        }).toUpperCase()}</span>`
    ).join("");
}

function renderThreatDistribution() {
    const urlThreats = records.filter(record =>
        record.type === "URL" &&
        /phishing/i.test(record.pred)
    ).length;

    const smsThreats = records.filter(record =>
        record.type === "SMS" &&
        /spam/i.test(record.pred)
    ).length;

    const total = urlThreats + smsThreats;

    document.getElementById("threatTotal").textContent = total;
    document.getElementById("urlThreatCount").textContent = urlThreats;
    document.getElementById("smsThreatCount").textContent = smsThreats;

    const donut = document.getElementById("threatDonut");

    if (!total) {
        donut.style.background = "#26342b";
        return;
    }

    const urlPercentage = urlThreats / total * 100;
    const urlDegrees = urlPercentage * 3.6;

    donut.style.background = `
        conic-gradient(
            #a8f078 0deg ${urlDegrees}deg,
            #d49b5e ${urlDegrees}deg 360deg
        )
    `;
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
                throw new Error(data.detail || "Scan failed.");
            }

            const prediction = String(data.prediction || "unknown");

            let risk = "Not available";

            if (type === "URL" &&
                Number.isFinite(Number(data.phishing_probability))) {
                risk = (Number(data.phishing_probability) * 100).toFixed(2) + "%";
            } else if (type === "SMS") {
                const probability = data.spam_probability ?? data.probability;

                if (probability !== undefined && probability !== null &&
                    Number.isFinite(Number(probability))) {
                    risk = (Number(probability) * 100).toFixed(2) + "%";
                }
            }

            showResult(outputId, data, type);

            const now = new Date();

            records.unshift({
                id: crypto.randomUUID(),
                input: value,
                type,
                pred: prediction,
                risk,
                model: data.model || (type === "URL" ? "Random Forest" : "Text detection model"),
                score: type === "URL"
                    ? data.phishing_probability
                    : (data.spam_probability ?? data.probability ?? null),
                timestamp: now.toISOString(),
                time: now.toLocaleString([], {
                    day: "2-digit",
                    month: "short",
                    hour: "2-digit",
                    minute: "2-digit"
                })
            });

            saveHistory();
            render();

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
    "urlForm", "urlInput", "urlOutput",
    "/predict/url", "url", "URL"
);

connect(
    "smsForm", "smsInput", "smsOutput",
    "/predict/text", "message", "SMS"
);

document.getElementById("clear").onclick = () => {
    if (!confirm("Clear all saved scan history?")) return;

    records = [];
    saveHistory();
    render();
};

document.getElementById("menu").onclick = () => {
    document.getElementById("sidebar").classList.toggle("open");
};

document.querySelectorAll(".sidebar nav a").forEach(link => {
    link.onclick = () => {
        document.getElementById("sidebar").classList.remove("open");
    };
});
document.getElementById("historySearch")
    .addEventListener("input", renderHistory);

document.getElementById("typeFilter")
    .addEventListener("change", renderHistory);

document.getElementById("resultFilter")
    .addEventListener("change", renderHistory);

const scanModal = document.getElementById("scanModal");
let selectedScanId = null;

function closeScanModal() {
    scanModal.classList.remove("active");
    selectedScanId = null;
}

function openScanModal(id) {
    const record = records.find(x => x.id === id);
    if (!record) return;

    selectedScanId = id;

    const threat = /spam|phishing/i.test(record.pred);

    document.getElementById("modalVerdict").textContent =
        record.pred.toUpperCase() +
        (threat ? " · THREAT DETECTED" : " · SAFE RESULT");

    document.getElementById("modalVerdict")
        .className = "modal-verdict" + (threat ? " threat" : "");

    document.getElementById("modalInput").textContent = record.input;
    document.getElementById("modalType").textContent = record.type;
    document.getElementById("modalModel").textContent =
        record.model || "Not recorded";

    const score = record.score;

    document.getElementById("modalScore").textContent =
        score !== null && score !== undefined &&
            Number.isFinite(Number(score))
            ? (Number(score) * 100).toFixed(2) + "%"
            : "Not available";

    document.getElementById("modalTime").textContent =
        record.timestamp
            ? new Date(record.timestamp).toLocaleString()
            : (record.time || "Not recorded");

    scanModal.classList.add("active");
}

document.getElementById("history").addEventListener("click", event => {
    const row = event.target.closest("tr[data-scan-id]");
    if (!row) return;

    openScanModal(row.dataset.scanId);
});

document.getElementById("closeModal").onclick = closeScanModal;
document.getElementById("closeModalBottom").onclick = closeScanModal;

scanModal.addEventListener("click", event => {
    if (event.target === scanModal) closeScanModal();
});

document.addEventListener("keydown", event => {
    if (event.key === "Escape") closeScanModal();
});

document.getElementById("deleteScan").onclick = () => {
    if (!selectedScanId) return;

    if (!confirm("Delete this scan from history?")) return;

    records = records.filter(x => x.id !== selectedScanId);

    saveHistory();
    closeScanModal();
    render();
};

render();
