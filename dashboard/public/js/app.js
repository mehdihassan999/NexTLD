document.addEventListener("DOMContentLoaded", () => {
    const toggleBtn = document.getElementById("sidebarToggle");
    const sidebar = document.getElementById("sidebar");
    if (toggleBtn && sidebar) {
        toggleBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
    }

    // Dark/Light Theme toggle
    const themeBtn = document.getElementById("themeToggle");
    if (localStorage.getItem("nextld_theme") === "light") {
        document.documentElement.classList.add("light-theme");
    }
    if (themeBtn) {
        themeBtn.addEventListener("click", () => {
            document.documentElement.classList.toggle("light-theme");
            const isLight = document.documentElement.classList.contains("light-theme");
            localStorage.setItem("nextld_theme", isLight ? "light" : "dark");
        });
    }

    // Raw JSON toggles
    document.querySelectorAll("[data-toggle-target]").forEach((btn) => {
        btn.addEventListener("click", () => {
            const targetId = btn.getAttribute("data-toggle-target");
            const el = targetId ? document.getElementById(targetId) : null;
            if (el) el.classList.toggle("hidden");
        });
    });

    // Chart.js Overview Analytics
    if (window.Chart && window.NEXTLD_CHARTS) {
        const expCtx = document.getElementById("expiryChart");
        if (expCtx) {
            new Chart(expCtx, {
                type: "doughnut",
                data: {
                    labels: window.NEXTLD_CHARTS.expiryLabels,
                    datasets: [{
                        data: window.NEXTLD_CHARTS.expiry,
                        backgroundColor: ["#ef4444", "#f97316", "#f59e0b", "#38bdf8", "#22c55e", "#64748b"]
                    }]
                },
                options: { plugins: { legend: { labels: { color: "#94a3b8" } } } }
            });
        }
        const sevCtx = document.getElementById("severityChart");
        if (sevCtx) {
            new Chart(sevCtx, {
                type: "bar",
                data: {
                    labels: window.NEXTLD_CHARTS.severityLabels,
                    datasets: [{
                        label: "Open Findings",
                        data: window.NEXTLD_CHARTS.severity,
                        backgroundColor: ["#dc2626", "#ef4444", "#f59e0b", "#38bdf8", "#64748b"]
                    }]
                },
                options: {
                    scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
                    plugins: { legend: { display: false } }
                }
            });
        }
    }
});
