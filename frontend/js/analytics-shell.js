
(() => {
    const sidebar = document.getElementById("sidebar");

    // Mobile sidebar
    document.getElementById("analyticsMenu")
        ?.addEventListener("click", () => {
            sidebar?.classList.toggle("open");
        });

    // Close sidebar after navigation
    document.querySelectorAll(".sidebar nav a").forEach(link => {
        link.addEventListener("click", () => {
            sidebar?.classList.remove("open");
        });
    });

    // Account details and admin navigation
    try {
        const user = JSON.parse(
            sessionStorage.getItem("scamshield_user") || "null"
        );

        const profile = document.getElementById("analyticsUser");

        if (user?.display_name && profile) {
            const name = document.createElement("span");
            name.textContent = user.display_name;

            const role = document.createElement("small");
            role.textContent = user.role === "admin"
                ? "Admin account"
                : "User account";

            profile.replaceChildren(name, role);
        }

        if (user?.role === "admin") {
            const adminLink = document.getElementById("adminLink");
            if (adminLink) adminLink.style.display = "block";
        }
    } catch (error) {
        console.error("Could not load account details.");
    }
})();
