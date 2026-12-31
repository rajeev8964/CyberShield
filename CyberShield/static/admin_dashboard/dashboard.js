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

    const drawLineChart = () => {
        const canvas = document.querySelector("#revenue-chart");
        const source = document.querySelector("#revenue-chart-data");
        if (!canvas || !source) return;
        const values = JSON.parse(source.textContent);
        const ctx = canvas.getContext("2d");
        const width = canvas.clientWidth;
        const height = canvas.height;
        canvas.width = width * window.devicePixelRatio;
        canvas.height = height * window.devicePixelRatio;
        ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
        ctx.clearRect(0, 0, width, height);
        ctx.strokeStyle = "#22D3EE";
        ctx.lineWidth = 2;
        ctx.beginPath();
        values.forEach((value, index) => {
            const max = Math.max(...values, 1);
            const x = (index / 11) * (width - 20) + 10;
            const y = height - 12 - (value / max) * (height - 24);
            if (index === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
        });
        ctx.stroke();
    };

    const drawStatusChart = () => {
        const canvas = document.querySelector("#project-status-chart");
        const source = document.querySelector("#project-status-chart-data");
        if (!canvas || !source) return;
        const rows = JSON.parse(source.textContent);
        const ctx = canvas.getContext("2d");
        const width = canvas.clientWidth;
        const height = canvas.height;
        canvas.width = width * window.devicePixelRatio;
        canvas.height = height * window.devicePixelRatio;
        ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
        ctx.clearRect(0, 0, width, height);
        const max = Math.max(...rows.map(row => row.total), 1);
        const barWidth = Math.max(12, (width - 30) / Math.max(rows.length, 1));
        rows.forEach((row, index) => {
            const barHeight = (row.total / max) * (height - 28);
            ctx.fillStyle = index % 2 === 0 ? "#22D3EE" : "#3B82F6";
            ctx.fillRect(index * barWidth + 12, height - 12 - barHeight, barWidth - 18, barHeight);
        });
    };

    drawLineChart();
    drawStatusChart();
    window.addEventListener("resize", () => {
        drawLineChart();
        drawStatusChart();
    });

    const tablePanel = document.querySelector(".project-list-page");
    const viewButtons = document.querySelectorAll(".view-button");
    const kanbanBoard = document.querySelector(".kanban-board");
    viewButtons.forEach((button) => {
        button.addEventListener("click", () => {
            viewButtons.forEach((item) => item.classList.remove("active"));
            button.classList.add("active");
            const showKanban = button.dataset.view === "kanban";
            if (kanbanBoard) kanbanBoard.classList.toggle("visible", showKanban);
            const table = document.querySelector("section.panel");
            if (table && kanbanBoard) table.hidden = showKanban;
        });
    });
});
