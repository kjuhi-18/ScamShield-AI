
const HISTORY_KEY = "scamshield_scan_history";

function getRecords() {
    try {
        const stored = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
        return Array.isArray(stored) ? stored : [];
    } catch (error) {
        console.error("Could not read scan history:", error);
        return [];
    }
}

function isThreat(record) {
    const prediction = String(record.pred || record.prediction || "").toLowerCase();
    return prediction === "phishing" || prediction === "spam";
}

function formatTime(record) {
    const dateValue = record.timestamp || record.createdAt;

    if (dateValue) {
        const date = new Date(dateValue);
        if (!Number.isNaN(date.getTime())) {
            return date.toLocaleString([], {
                day: "2-digit",
                month: "short",
                hour: "2-digit",
                minute: "2-digit"
            });
        }
    }

    return record.time || "Not available";
}

function renderKPIs(records) {
    const total = records.length;
    const threats = records.filter(isThreat).length;
    const safe = total - threats;
    const rate = total ? ((threats / total) * 100).toFixed(1) : "0.0";

    document.getElementById("totalScans").textContent = total;
    document.getElementById("threatScans").textContent = threats;
    document.getElementById("safeScans").textContent = safe;
    document.getElementById("threatRate").textContent = `${rate}%`;

    document.getElementById("donutTotal").textContent = total;
    document.getElementById("donutSafe").textContent = safe;
    document.getElementById("donutThreat").textContent = threats;

    const safeAngle = total ? (safe / total) * 360 : 0;

    document.getElementById("verdictDonut").style.background =
        `conic-gradient(#83fca3 0deg ${safeAngle}deg, #ff6666 ${safeAngle}deg 360deg)`;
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
        const value = record.timestamp || record.createdAt;
        if (!value) return;

        const date = new Date(value);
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
    const urls = records.filter(record =>
        String(record.type || "").toUpperCase() === "URL"
    ).length;

    const sms = records.filter(record =>
        String(record.type || "").toUpperCase() === "SMS"
    ).length;

    const total = urls + sms;
    const urlPercentage = total ? (urls / total) * 100 : 0;
    const smsPercentage = total ? (sms / total) * 100 : 0;

    document.getElementById("urlCount").textContent = urls;
    document.getElementById("smsCount").textContent = sms;

    document.getElementById("urlBar").style.width = `${urlPercentage}%`;
    document.getElementById("smsBar").style.width = `${smsPercentage}%`;
}

function renderThreatInsights(records) {
    const smsRecords = records.filter(record =>
        String(record.type || "").toUpperCase() === "SMS"
    );

    const urlRecords = records.filter(record =>
        String(record.type || "").toUpperCase() === "URL"
    );

    const smsThreats = smsRecords.filter(isThreat).length;
    const urlThreats = urlRecords.filter(isThreat).length;

    const smsRate = smsRecords.length
        ? (smsThreats / smsRecords.length) * 100
        : 0;

    const urlRate = urlRecords.length
        ? (urlThreats / urlRecords.length) * 100
        : 0;

    const totalThreats = smsThreats + urlThreats;
    const overallRate = records.length
        ? (totalThreats / records.length) * 100
        : 0;

    document.getElementById("smsThreats").textContent = smsThreats;
    document.getElementById("urlThreats").textContent = urlThreats;

    document.getElementById("smsThreatRate").textContent =
        `${smsRate.toFixed(1)}% threat rate`;

    document.getElementById("urlThreatRate").textContent =
        `${urlRate.toFixed(1)}% threat rate`;

    document.getElementById("overallThreatRate").textContent =
        `${overallRate.toFixed(1)}%`;
}


function renderRecentActivity(records) {
    const tbody = document.getElementById("recentAnalytics");
    tbody.innerHTML = "";

    const latest = [...records]
        .sort((a, b) => {
            const dateA = new Date(a.timestamp || a.createdAt || 0).getTime();
            const dateB = new Date(b.timestamp || b.createdAt || 0).getTime();
            return dateB - dateA;
        })
        .slice(0, 8);

    if (!latest.length) {
        tbody.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    No scans recorded yet. Try scanning a URL or SMS first.
                </td>
            </tr>`;
        return;
    }

    latest.forEach(record => {
        const threat = isThreat(record);
        const prediction = record.pred || record.prediction || "Unknown";

        const tr = document.createElement("tr");

        const input = document.createElement("td");
        input.className = "table-input";
        input.textContent = record.input || "—";
        input.title = record.input || "";

        const type = document.createElement("td");
        type.textContent = record.type || "—";

        const verdict = document.createElement("td");
        const pill = document.createElement("span");
        pill.className = `verdict-pill ${threat ? "threat" : "safe"}`;
        pill.textContent = String(prediction).toUpperCase();
        verdict.appendChild(pill);

        const model = document.createElement("td");
        model.textContent = record.model || "Not recorded";

        const time = document.createElement("td");
        time.textContent = formatTime(record);

        tr.append(input, type, verdict, model, time);
        tbody.appendChild(tr);
    });
}


function renderAnalytics() {
    const records = getRecords();

    renderKPIs(records);
    renderWeeklyChart(records);
    renderChannels(records);
    renderThreatInsights(records);
    renderRecentActivity(records);
}


document.addEventListener("DOMContentLoaded", () => {
    renderAnalytics();

    document.getElementById("refreshAnalytics")
        .addEventListener("click", renderAnalytics);

    // Refresh when returning to this tab after another page updates history.
    window.addEventListener("focus", renderAnalytics);

    // Refresh when another browser tab updates scan history.
    window.addEventListener("storage", event => {
        if (event.key === HISTORY_KEY) renderAnalytics();
    });
});
