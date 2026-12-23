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
    }
    return response;
}
let analyticsRecords = [];

function normalizeAnalyticsRecord(record) {
    const createdAt = record.created_at || record.timestamp || null;
    const score = record.score ?? null;

    return {
        id: String(record.id),
        input: record.input_text ?? record.input ?? "",
        type: String(record.scan_type ?? record.type ?? "").toUpperCase(),
        pred: record.prediction ?? record.pred ?? "unknown",
        model: record.model || "Not recorded",
        score,
        timestamp: createdAt,
        createdAt,
        time: createdAt ? new Date(createdAt).toLocaleString() : "Not available"
    };
}

async function getRecords() {
    const response = await apiFetch(`${API}/history?limit=200&offset=0`);
    const data = await response.json();

    if (!response.ok) {
        throw new Error(data.detail || data.message || "Could not load analytics data.");
    }

    return (data.records || []).map(normalizeAnalyticsRecord);
}

function classifyVerdict(record) {
    const prediction = String(record.pred || "").toLowerCase();
    if (["spam", "phishing", "malicious", "confirmed_threat"].includes(prediction)) return "threat";
    if (["safe", "ham", "legitimate", "no_known_threat_detected", "not_listed"].includes(prediction)) return "safe";
    return "unknown";
}

function isThreat(record) { return classifyVerdict(record) === "threat"; }

function renderKPIs(records) {
    const total = records.length;
    const threats = records.filter(isThreat).length;
    const safe = records.filter(r => classifyVerdict(r) === "safe").length;
    const unknown = total - threats - safe;
    const rate = total ? ((threats / total) * 100).toFixed(1) : "0.0";

    document.getElementById("totalScans").textContent = total;
    document.getElementById("threatScans").textContent = threats;
    document.getElementById("safeScans").textContent = safe;
    const unknownNode = document.getElementById("unknownScans");
    if (unknownNode) unknownNode.textContent = unknown;
    document.getElementById("threatRate").textContent = `${rate}%`;
    document.getElementById("donutTotal").textContent = total;
    document.getElementById("donutSafe").textContent = safe;
    document.getElementById("donutThreat").textContent = threats;
    const donutUnknownNode = document.getElementById("donutUnknown");
    if (donutUnknownNode) donutUnknownNode.textContent = unknown;

    const safeAngle = total ? (safe / total) * 360 : 0;
    const threatAngle = total ? (threats / total) * 360 : 0;
    const threatEnd = safeAngle + threatAngle;
    document.getElementById("verdictDonut").style.background =
        `conic-gradient(#83fca3 0deg ${safeAngle}deg, #ff6666 ${safeAngle}deg ${threatEnd}deg, #87939a ${threatEnd}deg 360deg)`;
}

function renderWeeklyChart(records) {
    const container = document.getElementById("weeklyChart");
    container.innerHTML = "";
    const days = [];

    for (let i = 6; i >= 0; i--) {
        const date = new Date();
        date.setHours(0, 0, 0, 0);
        date.setDate(date.getDate() - i);
        days.push({
            date,
            label: date.toLocaleDateString("en-US", { weekday: "short" }).toUpperCase(),
            count: 0
        });
    }

    records.forEach(record => {
        if (!record.timestamp) return;
        const date = new Date(record.timestamp);
        if (Number.isNaN(date.getTime())) return;
        date.setHours(0, 0, 0, 0);
        const day = days.find(item => item.date.getTime() === date.getTime());
        if (day) day.count++;
    });

    const maximum = Math.max(...days.map(day => day.count), 1);
    days.forEach(day => {
        const column = document.createElement("div");
        column.className = "chart-column";

        const area = document.createElement("div");
        area.className = "chart-bar-area";

        const bar = document.createElement("div");
        bar.className = "chart-bar";
        bar.style.height = `${Math.max((day.count / maximum) * 100, 2)}%`;

        const value = document.createElement("span");
        value.className = "chart-value";
        value.textContent = day.count;

        bar.appendChild(value);
        area.appendChild(bar);

        const label = document.createElement("span");
        label.className = "chart-bar-label";
        label.textContent = day.label;

        column.append(area, label);
        container.appendChild(column);
    });
}

function renderChannels(records) {
    const urls = records.filter(r => r.type === "URL").length;
    const sms = records.filter(r => r.type === "SMS").length;
    const combined = records.filter(r => r.type === "COMBINED").length;
    const total = urls + sms + combined;

    document.getElementById("urlCount").textContent = urls;
    document.getElementById("smsCount").textContent = sms;
    const combinedNode = document.getElementById("combinedCount");
    if (combinedNode) combinedNode.textContent = combined;
    document.getElementById("urlBar").style.width = `${total ? urls / total * 100 : 0}%`;
    document.getElementById("smsBar").style.width = `${total ? sms / total * 100 : 0}%`;
    const combinedBar = document.getElementById("combinedBar");
    if (combinedBar) combinedBar.style.width = `${total ? combined / total * 100 : 0}%`;
}

function renderThreatInsights(records) {
    const smsRecords = records.filter(r => r.type === "SMS");
    const urlRecords = records.filter(r => r.type === "URL");

    const smsThreats = smsRecords.filter(isThreat).length;
    const urlThreats = urlRecords.filter(isThreat).length;

    const smsRate = smsRecords.length ? smsThreats / smsRecords.length * 100 : 0;
    const urlRate = urlRecords.length ? urlThreats / urlRecords.length * 100 : 0;

    const overallRate = records.length
        ? records.filter(isThreat).length / records.length * 100 : 0;

    document.getElementById("smsThreats").textContent = smsThreats;
    document.getElementById("urlThreats").textContent = urlThreats;
    document.getElementById("smsThreatRate").textContent = `${smsRate.toFixed(1)}% threat rate`;
    document.getElementById("urlThreatRate").textContent = `${urlRate.toFixed(1)}% threat rate`;
    document.getElementById("overallThreatRate").textContent = `${overallRate.toFixed(1)}%`;
}

function renderRecentActivity(records) {
    const tbody = document.getElementById("recentAnalytics");
    tbody.innerHTML = "";

    const latest = [...records].sort((a, b) =>
        new Date(b.timestamp || 0).getTime() - new Date(a.timestamp || 0).getTime()
    ).slice(0, 8);

    if (!latest.length) {
        tbody.innerHTML = `<tr><td colspan="5" class="empty-state">
            No scans recorded yet. Try scanning a URL or SMS first.
        </td></tr>`;
        return;
    }

    latest.forEach(record => {
        const tr = document.createElement("tr");

        const input = document.createElement("td");
        input.className = "table-input";
        input.textContent = record.input || "—";
        input.title = record.input || "";

        const type = document.createElement("td");
        type.textContent = record.type || "—";

        const verdict = document.createElement("td");
        const pill = document.createElement("span");
        pill.className = `verdict-pill ${classifyVerdict(record)}`;
        pill.textContent = String(record.pred).toUpperCase();
        verdict.appendChild(pill);

        const model = document.createElement("td");
        model.textContent = record.model || "Not recorded";

        const time = document.createElement("td");
        time.textContent = record.time;

        tr.append(input, type, verdict, model, time);
        tbody.appendChild(tr);
    });
}

async function renderAnalytics() {
    const refresh = document.getElementById("refreshAnalytics");
    if (refresh) refresh.disabled = true;

    try {
        analyticsRecords = await getRecords();

        renderKPIs(analyticsRecords);
        renderWeeklyChart(analyticsRecords);
        renderChannels(analyticsRecords);
        renderThreatInsights(analyticsRecords);
        renderRecentActivity(analyticsRecords);

    } catch (error) {
        console.error("Analytics database request failed:", error);

        const tbody = document.getElementById("recentAnalytics");
        if (tbody) {
            tbody.innerHTML = `<tr><td colspan="5" class="empty-state">
                Could not load analytics from the database. Check that FastAPI is running.
            </td></tr>`;
        }

    } finally {
        if (refresh) refresh.disabled = false;
    }
}

document.addEventListener("DOMContentLoaded", () => {
    renderAnalytics();

    document.getElementById("refreshAnalytics")
        ?.addEventListener("click", renderAnalytics);

    window.addEventListener("focus", renderAnalytics);
});

const analyticsLogout = document.getElementById("analyticsLogout");
if (analyticsLogout) analyticsLogout.addEventListener("click", () => {
    sessionStorage.removeItem("scamshield_access_token");
    sessionStorage.removeItem("scamshield_user");
    window.location.replace("auth.html");
});
