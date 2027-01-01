document.addEventListener("DOMContentLoaded", () => {
    const body = document.body;
    const sidebar = document.querySelector("#admin-sidebar");
    const sidebarToggle = document.querySelector(".sidebar-toggle");
    const themeToggle = document.querySelector(".theme-toggle");
    const loader = document.querySelector(".page-loader");
    const themeStorageKey = "cybershield-admin-theme";
    const sidebarStorageKey = "cybershield-sidebar-collapsed";
    const chartInstances = new Map();
    const chartSource = document.querySelector("#dashboard-chart-data");
    const projectSource = document.querySelector("#project-status-chart-data");
    const chartData = chartSource ? JSON.parse(chartSource.textContent) : null;
    const projectRows = projectSource ? JSON.parse(projectSource.textContent) : [];

    const savedTheme = localStorage.getItem(themeStorageKey);
    if (savedTheme === "light" || savedTheme === "dark") body.dataset.theme = savedTheme;
    const updateThemeLabel = () => {
        const isLight = body.dataset.theme === "light";
        const label = isLight ? "Dark mode" : "Light mode";
        const text = themeToggle && themeToggle.querySelector(".theme-label");
        if (text) text.textContent = label;
        if (themeToggle) {
            themeToggle.setAttribute("aria-label", `Switch to ${label.toLowerCase()}`);
            themeToggle.setAttribute("aria-pressed", String(isLight));
        }
    };
    updateThemeLabel();
    if (themeToggle) {
        themeToggle.addEventListener("click", () => {
            body.dataset.theme = body.dataset.theme === "light" ? "dark" : "light";
            localStorage.setItem(themeStorageKey, body.dataset.theme);
            updateThemeLabel();
            renderCharts();
        });
    }

    const isMobile = () => window.matchMedia("(max-width: 820px)").matches;
    const updateSidebarToggle = () => {
        if (!sidebarToggle || !sidebar) return;
        const expanded = isMobile()
            ? sidebar.classList.contains("open")
            : !body.classList.contains("sidebar-collapsed");
        sidebarToggle.setAttribute("aria-expanded", String(expanded));
        sidebarToggle.setAttribute(
            "aria-label",
            isMobile()
                ? (expanded ? "Close navigation" : "Open navigation")
                : (expanded ? "Collapse sidebar" : "Expand sidebar"),
        );
    };
    const setSidebarOpen = (open) => {
        if (!sidebar || !sidebarToggle) return;
        sidebar.classList.toggle("open", open && isMobile());
        updateSidebarToggle();
    };
    if (sidebarToggle && sidebar) {
        const collapsed = localStorage.getItem(sidebarStorageKey) === "true";
        if (collapsed && !isMobile()) body.classList.add("sidebar-collapsed");
        updateSidebarToggle();
        sidebarToggle.addEventListener("click", () => {
            if (isMobile()) {
                setSidebarOpen(!sidebar.classList.contains("open"));
            } else {
                const collapsedNow = body.classList.toggle("sidebar-collapsed");
                localStorage.setItem(sidebarStorageKey, String(collapsedNow));
                updateSidebarToggle();
            }
        });
        sidebar.addEventListener("click", (event) => {
            if (isMobile() && event.target.closest("a")) setSidebarOpen(false);
        });
        document.addEventListener("keydown", (event) => {
            if (event.key === "Escape") setSidebarOpen(false);
        });
        window.addEventListener("resize", () => {
            if (!isMobile()) setSidebarOpen(false);
            updateSidebarToggle();
        });
    }
    document.querySelectorAll(".nav-group").forEach((group) => {
        const summary = group.querySelector("summary");
        if (!summary) return;
        summary.addEventListener("click", (event) => {
            event.preventDefault();
            if (group.open) {
                group.classList.add("closing");
                const delay = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 150;
                window.setTimeout(() => {
                    group.open = false;
                    group.classList.remove("closing");
                }, delay);
            } else {
                group.open = true;
                group.classList.remove("closing");
            }
        });
    });

    document.querySelectorAll("form").forEach((form) => {
        form.addEventListener("submit", () => {
            if (loader) loader.classList.add("loading");
        });
    });

    document.addEventListener("keydown", (event) => {
        const target = event.target;
        const isTyping = target instanceof HTMLElement
            && (target.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName));
        if (event.key === "/" && !isTyping) {
            const search = document.querySelector("#admin-global-search");
            if (search) {
                event.preventDefault();
                search.focus();
            }
        }
    });

    const numberValue = (value) => Number.isFinite(Number(value)) ? Number(value) : 0;
    const hasValues = (series) => series.some((value) => numberValue(value) !== 0);
    const showEmptyState = (element, title) => {
        element.classList.add("chart-empty");
        element.innerHTML = `<div class="empty-state"><span class="empty-symbol" aria-hidden="true">⌁</span><strong>${title}</strong><p>Real records will appear here as your business grows.</p></div>`;
    };
    const themeColors = () => {
        const styles = getComputedStyle(body);
        return {
            text: styles.getPropertyValue("--text").trim(),
            muted: styles.getPropertyValue("--muted").trim(),
            border: styles.getPropertyValue("--panel-border").trim(),
        };
    };
    const baseOptions = (formatCurrency = false) => {
        const colors = themeColors();
        return {
            responsive: true,
            maintainAspectRatio: false,
            animation: window.matchMedia("(prefers-reduced-motion: reduce)").matches
                ? false
                : { duration: 430, easing: "easeOutQuart" },
            interaction: { intersect: false, mode: "index" },
            plugins: {
                legend: { display: false },
                tooltip: {
                    displayColors: true,
                    backgroundColor: body.dataset.theme === "light" ? "#17283b" : "#101c2b",
                    titleColor: "#f2f7fb",
                    bodyColor: "#c5d5e1",
                    borderColor: "rgba(140, 180, 203, .2)",
                    borderWidth: 1,
                    padding: 10,
                    callbacks: formatCurrency ? {
                        label(context) {
                            return `${context.dataset.label}: ₹${numberValue(context.raw).toLocaleString("en-IN", { maximumFractionDigits: 0 })}`;
                        },
                    } : {},
                },
            },
            scales: {
                x: {
                    grid: { display: false, drawBorder: false },
                    border: { display: false },
                    ticks: { color: colors.muted, maxRotation: 0, autoSkip: false, font: { size: 9 } },
                },
                y: {
                    beginAtZero: true,
                    border: { display: false, dash: [3, 3] },
                    grid: { color: colors.border, drawTicks: false },
                    ticks: {
                        color: colors.muted,
                        maxTicksLimit: 5,
                        padding: 7,
                        font: { size: 9 },
                        callback(value) {
                            return formatCurrency
                                ? `₹${Number(value).toLocaleString("en-IN", { notation: "compact", maximumFractionDigits: 1 })}`
                                : value;
                        },
                    },
                },
            },
        };
    };
    const drawChart = (element, config) => {
        if (!element || element.classList.contains("chart-empty")) return;
        const canvas = element.querySelector("canvas");
        if (!canvas) return;
        const chart = new Chart(canvas, config);
        chartInstances.set(element.id, chart);
    };
    const renderCharts = () => {
        chartInstances.forEach((chart) => chart.destroy());
        chartInstances.clear();
        if (!chartData || !window.Chart) return;

        const colors = themeColors();
        const months = chartData.months;
        const finance = document.querySelector("#finance-chart");
        if (finance) {
            const revenue = chartData.revenue || [];
            const expenses = chartData.expenses || [];
            if (!hasValues(revenue) && !hasValues(expenses)) {
                showEmptyState(finance, "No financial data for this period");
            } else {
                drawChart(finance, {
                    type: "bar",
                    data: {
                        labels: months,
                        datasets: [
                            { label: "Revenue", data: revenue, backgroundColor: "#47d2e2", borderRadius: 4, maxBarThickness: 15, categoryPercentage: .72 },
                            { label: "Expenses", data: expenses, backgroundColor: "#668bf2", borderRadius: 4, maxBarThickness: 15, categoryPercentage: .72 },
                        ],
                    },
                    options: baseOptions(true),
                });
            }
        }

        const net = document.querySelector("#net-chart");
        if (net) {
            const values = chartData.net || [];
            if (!hasValues(values)) {
                showEmptyState(net, "No financial data for this period");
            } else {
                const options = baseOptions(true);
                options.scales.y.beginAtZero = false;
                drawChart(net, {
                    type: "line",
                    data: {
                        labels: months,
                        datasets: [{
                            label: "Net recorded profit",
                            data: values,
                            borderColor: "#47d2e2",
                            backgroundColor: "rgba(71, 210, 226, .12)",
                            fill: true,
                            tension: .34,
                            borderWidth: 2,
                            pointRadius: 2,
                            pointHoverRadius: 4,
                            pointBackgroundColor: "#111d2e",
                            pointBorderColor: "#47d2e2",
                        }],
                    },
                    options,
                });
            }
        }

        const projects = document.querySelector("#project-status-chart");
        if (projects) {
            const rows = projectRows.filter((row) => numberValue(row.total) > 0);
            if (!rows.length) {
                showEmptyState(projects, "No projects to display");
            } else {
                const total = rows.reduce((sum, row) => sum + numberValue(row.total), 0);
                const config = baseOptions();
                config.plugins.legend = {
                    display: true,
                    position: "bottom",
                    labels: {
                        color: colors.muted,
                        usePointStyle: true,
                        pointStyle: "circle",
                        boxWidth: 7,
                        boxHeight: 7,
                        padding: 12,
                        font: { size: 9 },
                    },
                };
                drawChart(projects, {
                    type: "doughnut",
                    data: {
                        labels: rows.map((row) => row.status),
                        datasets: [{
                            data: rows.map((row) => numberValue(row.total)),
                            backgroundColor: ["#47d2e2", "#668bf2", "#9b84ed", "#59c99e", "#e7b45d", "#e77e97", "#699bbf", "#9aabbc"],
                            borderWidth: 0,
                            hoverOffset: 4,
                        }],
                    },
                    options: {
                        ...config,
                        cutout: "72%",
                        plugins: {
                            ...config.plugins,
                            tooltip: {
                                ...config.plugins.tooltip,
                                callbacks: { label: (context) => `${context.label}: ${context.raw}` },
                            },
                        },
                    },
                    plugins: [{
                        id: "projectTotalCenter",
                        afterDraw(chart) {
                            const { left, right, top, bottom } = chart.chartArea;
                            const context = chart.ctx;
                            const centerX = (left + right) / 2;
                            const centerY = (top + bottom) / 2;
                            context.save();
                            context.textAlign = "center";
                            context.fillStyle = colors.text;
                            context.font = "700 20px Inter, Segoe UI, sans-serif";
                            context.fillText(String(total), centerX, centerY + 1);
                            context.fillStyle = colors.muted;
                            context.font = "9px Inter, Segoe UI, sans-serif";
                            context.fillText("PROJECTS", centerX, centerY + 16);
                            context.restore();
                        },
                    }],
                });
            }
        }

        const clients = document.querySelector("#client-chart");
        if (clients) {
            const values = chartData.clients || [];
            if (!hasValues(values)) {
                showEmptyState(clients, "No new clients for this period");
            } else {
                drawChart(clients, {
                    type: "bar",
                    data: {
                        labels: months,
                        datasets: [{
                            label: "New clients",
                            data: values,
                            backgroundColor: "#58c7d8",
                            borderRadius: 4,
                            maxBarThickness: 23,
                            categoryPercentage: .7,
                        }],
                    },
                    options: baseOptions(),
                });
            }
        }

        const enquiries = document.querySelector("#inquiry-chart");
        if (enquiries) {
            const enquiryValues = chartData.enquiries || [];
            const requestValues = chartData.requests || [];
            if (!hasValues(enquiryValues) && !hasValues(requestValues)) {
                showEmptyState(enquiries, "No enquiries or requests for this period");
            } else {
                const options = baseOptions();
                options.scales.y.ticks.callback = (value) => value;
                drawChart(enquiries, {
                    type: "bar",
                    data: {
                        labels: months,
                        datasets: [
                            { label: "Enquiries", data: enquiryValues, backgroundColor: "#47d2e2", borderRadius: 4, maxBarThickness: 15, categoryPercentage: .72 },
                            { label: "Requests", data: requestValues, backgroundColor: "#9b84ed", borderRadius: 4, maxBarThickness: 15, categoryPercentage: .72 },
                        ],
                    },
                    options,
                });
            }
        }
    };
    renderCharts();

    document.querySelectorAll(".metric-value[data-count]").forEach((counter) => {
        const target = numberValue(counter.dataset.count);
        if (target < 10 || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
        const isCurrency = counter.classList.contains("currency-value");
        const start = performance.now();
        const duration = 550;
        const tick = (now) => {
            const progress = Math.min((now - start) / duration, 1);
            const eased = 1 - (1 - progress) ** 3;
            const value = Math.round(target * eased);
            const formatted = value.toLocaleString("en-IN");
            counter.textContent = isCurrency ? `₹${formatted}` : formatted;
            if (progress < 1) window.requestAnimationFrame(tick);
        };
        window.requestAnimationFrame(tick);
    });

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
