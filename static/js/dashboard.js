/* AegisScan Dashboard Chart.js Initializer */

(function () {
  function initDashboardCharts() {
    const dataEl = document.getElementById("aegis-chart-data");
    if (!dataEl || typeof Chart === "undefined") {
      return;
    }

    let payload;
    try {
      payload = JSON.parse(dataEl.textContent);
    } catch (e) {
      return;
    }

    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "rgba(148, 163, 184, 0.14)";

    // 1. Vulnerability Category Pie / Doughnut Chart
    const pieCanvas = document.getElementById("categoryPieChart");
    if (pieCanvas && payload.categories) {
      new Chart(pieCanvas, {
        type: "doughnut",
        data: {
          labels: payload.categories.labels,
          datasets: [
            {
              data: payload.categories.values,
              backgroundColor: [
                "#22d3ee",
                "#10b981",
                "#f97316",
                "#f59e0b",
                "#ef4444",
                "#8b5cf6",
                "#0ea5e9",
              ],
              borderColor: "#0d1726",
              borderWidth: 2,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: { boxWidth: 12, padding: 12 },
            },
          },
        },
      });
    }

    // 2. Severity Distribution Bar Chart
    const sevCanvas = document.getElementById("severityBarChart");
    if (sevCanvas && payload.severity) {
      new Chart(sevCanvas, {
        type: "bar",
        data: {
          labels: payload.severity.labels,
          datasets: [
            {
              label: "Findings",
              data: payload.severity.values,
              backgroundColor: [
                "rgba(239, 68, 68, 0.78)",
                "rgba(249, 115, 22, 0.78)",
                "rgba(245, 158, 11, 0.78)",
                "rgba(14, 165, 233, 0.78)",
                "rgba(100, 116, 139, 0.78)",
              ],
              borderRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { display: false },
          },
          scales: {
            y: {
              beginAtZero: true,
              ticks: { precision: 0 },
            },
          },
        },
      });
    }

    // 3. Scan Activity Chart (Vulnerabilities vs Passed Checks)
    const actCanvas = document.getElementById("scanActivityChart");
    if (actCanvas && payload.activity) {
      new Chart(actCanvas, {
        type: "line",
        data: {
          labels: payload.activity.labels,
          datasets: [
            {
              label: "Vulnerabilities Detected",
              data: payload.activity.vulns,
              borderColor: "#f97316",
              backgroundColor: "rgba(249, 115, 22, 0.15)",
              tension: 0.3,
              fill: true,
            },
            {
              label: "Security Checks Passed",
              data: payload.activity.passed,
              borderColor: "#10b981",
              backgroundColor: "rgba(16, 185, 129, 0.15)",
              tension: 0.3,
              fill: true,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { position: "bottom" },
          },
          scales: {
            y: {
              beginAtZero: true,
              ticks: { precision: 0 },
            },
          },
        },
      });
    }
  }

  document.addEventListener("DOMContentLoaded", initDashboardCharts);
})();
