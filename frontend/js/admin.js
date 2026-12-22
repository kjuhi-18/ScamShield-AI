const API = "http://127.0.0.1:8000";
const token = sessionStorage.getItem("scamshield_access_token");
if (!token) window.location.replace("auth.html");
async function adminFetch(url, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("Authorization", `Bearer ${token}`);
    const response = await fetch(url, { ...options, headers });
    if (response.status === 401) {
        sessionStorage.removeItem("scamshield_access_token");
        sessionStorage.removeItem("scamshield_user");
        window.location.replace("auth.html");
    }
    if (response.status === 403) throw new Error("Administrator access required.");
    return response;
}
async function loadAdmin() {
    const overviewResponse = await adminFetch(`${API}/admin/overview`);
    const overview = await overviewResponse.json();
    if (!overviewResponse.ok) throw new Error(overview.detail || "Could not load admin overview.");
    document.getElementById("usersCount").textContent = overview.users;
    document.getElementById("activeCount").textContent = overview.active_users;
    document.getElementById("scansCount").textContent = overview.total_scans;
    const usersResponse = await adminFetch(`${API}/admin/users`);
    const data = await usersResponse.json();
    if (!usersResponse.ok) throw new Error(data.detail || "Could not load users.");
    document.getElementById("adminMessage").textContent = `${data.total} account(s) found. Legacy scans without an owner: ${overview.legacy_unassigned_scans}.`;
    document.getElementById("usersBody").innerHTML = data.users.map(user => `
      <tr><td>${escapeHtml(user.display_name)}</td><td>${escapeHtml(user.email)}</td><td>${escapeHtml(user.role)}</td>
      <td>${user.is_active ? "Active" : "Disabled"}</td><td>${user.created_at ? new Date(user.created_at).toLocaleDateString() : "—"}</td>
      <td>${user.role === "admin" ? "—" : `<button data-user-id="${Number(user.id)}" data-active="${user.is_active ? "true" : "false"}">${user.is_active ? "Deactivate" : "Activate"}</button>`}</td></tr>
    `).join("");
}
function escapeHtml(value) { return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"}[c])); }
document.getElementById("usersBody").addEventListener("click", async event => {
    const button = event.target.closest("button[data-user-id]");
    if (!button) return;
    const next = button.dataset.active !== "true";
    button.disabled = true;
    try {
        const response = await adminFetch(`${API}/admin/users/${button.dataset.userId}/status?is_active=${next}`, { method: "PATCH" });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Could not update account.");
        await loadAdmin();
    } catch (error) { document.getElementById("adminMessage").textContent = error.message; button.disabled = false; }
});
document.getElementById("adminLogout").addEventListener("click", () => {
    sessionStorage.removeItem("scamshield_access_token"); sessionStorage.removeItem("scamshield_user"); window.location.replace("auth.html");
});
loadAdmin().catch(error => { document.getElementById("adminMessage").textContent = error.message; });
