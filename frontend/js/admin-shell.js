(() => {
  const sidebar = document.getElementById("sidebar");
  document.getElementById("adminMenu")?.addEventListener("click", () => sidebar?.classList.toggle("open"));
  document.querySelectorAll(".sidebar nav a").forEach(link =>
    link.addEventListener("click", () => sidebar?.classList.remove("open"))
  );
  try {
    const user = JSON.parse(sessionStorage.getItem("scamshield_user") || "null");
    if (user?.display_name) {
      const el = document.getElementById("adminSidebarUser");
      if (el) {
        const safeName = String(user.display_name).replace(/[&<>"']/g, c =>
          ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#039;"}[c])
        );
        el.innerHTML = `${safeName}<small>Admin account</small>`;
      }
    }
  } catch {}
})();
