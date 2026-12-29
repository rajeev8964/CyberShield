document.addEventListener("DOMContentLoaded", () => {
    const body = document.body;
    const sidebar = document.querySelector("#admin-sidebar");
    const sidebarToggle = document.querySelector(".sidebar-toggle");
    const themeToggle = document.querySelector(".theme-toggle");
    const loader = document.querySelector(".page-loader");

    const savedTheme = localStorage.getItem("cybershield-admin-theme");
    if (savedTheme === "light") body.dataset.theme = "light";
    if (savedTheme === "dark") body.dataset.theme = "dark";
    const updateThemeLabel = () => {
        themeToggle.textContent = body.dataset.theme === "light" ? "Dark mode" : "Light mode";
    };
    if (themeToggle) {
        updateThemeLabel();
        themeToggle.addEventListener("click", () => {
            body.dataset.theme = body.dataset.theme === "light" ? "dark" : "light";
            localStorage.setItem("cybershield-admin-theme", body.dataset.theme);
            updateThemeLabel();
        });
    }

    const collapsed = localStorage.getItem("cybershield-sidebar-collapsed") === "true";
    if (collapsed && window.innerWidth > 820) body.classList.add("sidebar-collapsed");
    if (sidebarToggle) {
        sidebarToggle.addEventListener("click", () => {
            if (window.innerWidth <= 820) {
                const open = sidebar.classList.toggle("open");
                sidebarToggle.setAttribute("aria-expanded", String(open));
            } else {
                const collapsedNow = body.classList.toggle("sidebar-collapsed");
                localStorage.setItem("cybershield-sidebar-collapsed", String(collapsedNow));
                sidebarToggle.setAttribute("aria-expanded", String(!collapsedNow));
            }
        });
    }

    document.querySelectorAll("form").forEach((form) => {
        form.addEventListener("submit", () => {
            if (loader) loader.classList.add("loading");
        });
    });
});
