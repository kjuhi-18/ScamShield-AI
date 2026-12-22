const API_BASE_URL = "http://127.0.0.1:8000";
const tabs = document.querySelectorAll(".tab");
const input = document.getElementById("scanInput");
const label = document.getElementById("scanLabel");
const hint = document.getElementById("inputHint");
const form = document.getElementById("scanForm");
const button = document.getElementById("scanButton");
const result = document.getElementById("scanResult");
let mode = "url";
document.getElementById("year").textContent = new Date().getFullYear();

function setMode(next) {
  mode = next;
  tabs.forEach(tab => tab.classList.toggle("active", tab.dataset.tab === mode));
  label.textContent = mode === "url" ? "PASTE A URL TO INSPECT" : "PASTE A MESSAGE TO INSPECT";
  input.placeholder = mode === "url" ? "https://example.com/login" : "Congratulations! You have won a prize...";
  hint.textContent = mode === "url" ? "We'll assess the URL for phishing indicators." : "We'll analyse the message for spam indicators.";
  result.className = "result";
  result.textContent = "◎  Your analysis will appear here.";
}
tabs.forEach(tab => tab.addEventListener("click", () => setMode(tab.dataset.tab)));
document.querySelectorAll("[data-mode]").forEach(link => link.addEventListener("click", () => setMode(link.dataset.mode)));

form.addEventListener("submit", async event => {
  event.preventDefault();
  const value = input.value.trim();
  if (!value) return;
  button.disabled = true;
  button.textContent = "Analysing…";
  result.className = "result";
  result.textContent = "Sending input to ScamShield AI…";
  const endpoint = mode === "url" ? "/predict/url" : "/predict/text";
  const payload = mode === "url" ? {url: value} : {message: value};
  const token = sessionStorage.getItem("scamshield_access_token");
  if (!token) {
    result.className = "result error";
    result.textContent = "Sign in to run scans. Opening secure sign-in…";
    window.setTimeout(() => window.location.href = "auth.html", 500);
    button.disabled = false;
    button.textContent = "Analyse ↗";
    return;
  }
  try {
    const response = await fetch(`${API_BASE_URL}${endpoint}`, {
      method: "POST",
      headers: {"Content-Type": "application/json", "Authorization": `Bearer ${token}`},
      body: JSON.stringify(payload)
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || "Scan failed.");
    result.className = "result success";
    if (mode === "url") {
      const risk = (Number(data.phishing_probability) * 100).toFixed(2);
      result.textContent = `${String(data.prediction).toUpperCase()} · Phishing probability: ${risk}%`;
    } else {
      result.textContent = `${String(data.prediction).toUpperCase()} · Model: ${data.model || "Default"}`;
    }
  } catch (error) {
    result.className = "result error";
    result.textContent = error.message.includes("Failed to fetch")
      ? "Couldn't reach the API. Start FastAPI and configure CORS for this frontend."
      : error.message;
  } finally {
    button.disabled = false;
    button.textContent = "Analyse ↗";
  }
});
const menu = document.getElementById("menuToggle");
const nav = document.getElementById("navLinks");
menu.addEventListener("click", () => nav.classList.toggle("open"));
nav.querySelectorAll("a").forEach(a => a.addEventListener("click", () => nav.classList.remove("open")));
