const API = "http://127.0.0.1:8000";
const form = document.getElementById("authForm");
const loginTab = document.getElementById("loginTab");
const registerTab = document.getElementById("registerTab");
const nameField = document.getElementById("nameField");
const submitButton = document.getElementById("submitButton");
const message = document.getElementById("authMessage");
let mode = "login";

if (sessionStorage.getItem("scamshield_access_token")) {
    window.location.replace("dashboard.html");
}

function setMode(next) {
    mode = next;
    const registering = mode === "register";
    loginTab.classList.toggle("active", !registering);
    registerTab.classList.toggle("active", registering);
    nameField.classList.toggle("hidden", !registering);
    document.getElementById("displayName").required = registering;
    document.getElementById("password").autocomplete = registering ? "new-password" : "current-password";
    submitButton.textContent = registering ? "Create account ↗" : "Sign in ↗";
    message.textContent = "";
}
loginTab.addEventListener("click", () => setMode("login"));
registerTab.addEventListener("click", () => setMode("register"));

form.addEventListener("submit", async event => {
    event.preventDefault();
    message.textContent = "";
    submitButton.disabled = true;
    const payload = {
        email: document.getElementById("email").value.trim(),
        password: document.getElementById("password").value,
    };
    if (mode === "register") payload.display_name = document.getElementById("displayName").value.trim();
    try {
        const response = await fetch(`${API}/auth/${mode === "register" ? "register" : "login"}`, {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!response.ok) {
            const detail = data.detail;
            throw new Error(typeof detail === "string" ? detail : "Unable to authenticate. Check your details.");
        }
        sessionStorage.setItem("scamshield_access_token", data.access_token);
        sessionStorage.setItem("scamshield_user", JSON.stringify(data.user));
        window.location.replace("dashboard.html");
    } catch (error) {
        message.textContent = error.message || "Could not connect to ScamShield AI.";
    } finally {
        submitButton.disabled = false;
    }
});
