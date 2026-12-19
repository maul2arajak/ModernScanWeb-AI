// Riwayat scan: daftar, buka, hapus satu/semua, dan penanganan klik tombol dinamis.

const ACTIVE_STATUSES = ["queued", "running"];

async function loadTrendStats() {
  if (!els.trendStatsSummary || !els.trendChartWrap) return;
  try {
    const res = await api("/api/scans/stats");
    if (!res.ok) return;
    const stats = await res.json();
    const sev = stats.severities || {};
    const critHigh = (sev.CRITICAL || 0) + (sev.HIGH || 0);
    const totalFindings = Object.values(sev).reduce((a, b) => a + b, 0);

    els.trendStatsSummary.innerHTML = `
      <div class="kpi-card">
        <span class="kpi-label">Total Pemindaian</span>
        <strong class="kpi-value">${stats.total_scans || 0}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Rata-rata Skor</span>
        <strong class="kpi-value">${stats.average_score != null ? `${stats.average_score}/100` : "-"}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Temuan Kritis &amp; Tinggi</span>
        <strong class="kpi-value kpi-danger">${critHigh}</strong>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Total Temuan Tercatat</span>
        <strong class="kpi-value">${totalFindings}</strong>
      </div>`;

    const trend = stats.trend || [];
    if (!trend.length) {
      els.trendChartWrap.innerHTML = '<p class="empty-note">Grafik tren skor akan muncul otomatis setelah ada minimal 1 pemindaian yang selesai.</p>';
      return;
    }

    const W = 680, H = 180, padL = 38, padR = 24, padT = 22, padB = 34;
    const plotW = W - padL - padR;
    const plotH = H - padT - padB;
    const pts = trend.map((item, idx) => {
      const x = trend.length === 1 ? padL + plotW / 2 : padL + (idx / (trend.length - 1)) * plotW;
      const y = padT + ((100 - Math.max(0, Math.min(100, item.score))) / 100) * plotH;
      return { x: Number(x.toFixed(1)), y: Number(y.toFixed(1)), ...item };
    });

    const polyline = pts.map((p) => `${p.x},${p.y}`).join(" ");
    const areaPath = pts.length > 1
      ? `M ${pts[0].x},${padT + plotH} L ${pts.map((p) => `${p.x},${p.y}`).join(" L ")} L ${pts[pts.length - 1].x},${padT + plotH} Z`
      : "";
    const grid = [0, 50, 100].map((v) => {
      const y = (padT + ((100 - v) / 100) * plotH).toFixed(1);
      return `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" class="trend-grid" />
              <text x="${padL - 8}" y="${Number(y) + 4}" text-anchor="end" class="trend-axis">${v}</text>`;
    }).join("");
    const dots = pts.map((p, i) => {
      const shortHost = String(p.target || "").replace(/^https?:\/\//i, "").slice(0, 14);
      return `<g>
        <circle cx="${p.x}" cy="${p.y}" r="5" class="trend-dot"><title>${escapeHtml(p.target)} — Skor ${p.score}/100 (${escapeHtml(p.grade)})</title></circle>
        <text x="${p.x}" y="${Math.max(13, p.y - 10)}" text-anchor="middle" class="trend-score">${p.score}</text>
        <text x="${p.x}" y="${H - 10}" text-anchor="middle" class="trend-axis">#${i + 1} ${escapeHtml(shortHost)}</text>
      </g>`;
    }).join("");

    els.trendChartWrap.innerHTML = `
      <svg class="trend-svg" viewBox="0 0 ${W} ${H}" role="img" aria-label="Grafik tren skor keamanan">
        ${grid}
        ${areaPath ? `<path d="${areaPath}" class="trend-area" />` : ""}
        ${pts.length > 1 ? `<polyline points="${polyline}" class="trend-line" />` : ""}
        ${dots}
      </svg>`;
  } catch (_) {}
}

async function loadHistory() {
  loadTrendStats();
  try {
    const res = await api("/api/scans");
    if (!res.ok) return;
    const rows = await res.json();
    els.deleteAllBtn.disabled = rows.length === 0;
    if (!rows.length) {
      els.historyBody.innerHTML = '<tr><td colspan="6" class="muted">Belum ada riwayat pemindaian.</td></tr>';
      return;
    }
    els.historyBody.innerHTML = rows
      .map((r) => {
        const active = ACTIVE_STATUSES.includes(r.status);
        return `
        <tr>
          <td>${escapeHtml(r.target)}</td>
          <td>${escapeHtml(r.mode)}</td>
          <td><span class="badge st-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span>${r.incomplete_modules?.length ? ' <span class="muted">(tidak lengkap)</span>' : ""}</td>
          <td>${r.total_findings} (C:${r.critical_count} H:${r.high_count} M:${r.medium_count})</td>
          <td class="muted">${escapeHtml(formatDate(r.created_at))}</td>
          <td class="row-actions">
            <button class="btn btn-sm" type="button" data-action="open" data-id="${escapeHtml(r.id)}">Buka</button>
            ${
              active
                ? `<button class="btn btn-sm btn-danger" type="button" data-action="stop" data-id="${escapeHtml(r.id)}">Stop</button>`
                : `<button class="btn btn-sm btn-danger" type="button" data-action="delete" data-id="${escapeHtml(r.id)}">Hapus</button>`
            }
          </td>
        </tr>`;
      })
      .join("");
  } catch (_) {}
}

async function inspectJob(jobId) {
  const data = await loadScanDetail(jobId);
  if (data && ACTIVE_STATUSES.includes(data.status) && typeof startPolling === "function") {
    startPolling(jobId);
  }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function resetResultPanels() {
  state.currentJobId = null;
  state.currentJobStatus = null;
  state.lastRawOutput = "";
  state.lastFindings = [];
  if (typeof resetAiPanel === "function") resetAiPanel();
  setStatus("idle");
  els.findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">Belum ada hasil. Masukkan link website di atas lalu klik <strong>Mulai Cek</strong>.</td></tr>';
  els.solutionsContainer.innerHTML = '<p class="empty-note">Panduan perbaikan akan muncul di sini setelah pemeriksaan selesai.</p>';
  if (els.outputBox) els.outputBox.textContent = "Belum ada log...";
  els.downloadHtmlBtn.disabled = true;
  els.downloadJsonBtn.disabled = true;
  els.downloadTxtBtn.disabled = true;
  els.downloadCsvBtn.disabled = true;
  els.downloadSarifBtn.disabled = true;
  if (els.downloadSiemBtn) els.downloadSiemBtn.disabled = true;
  state.summaryJobId = null;
  els.summaryBox.classList.add("hidden");
  els.categoryBox.classList.add("hidden");
  state.categoryJobId = null;
  document.getElementById("coverageBox")?.remove();
}

async function deleteJob(jobId) {
  if (!window.confirm("Hapus riwayat ini beserta temuan dan file laporannya? Tindakan ini tidak bisa dibatalkan.")) return;
  try {
    const res = await api(`/api/scans/${encodeURIComponent(jobId)}`, { method: "DELETE" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Gagal menghapus riwayat.");
      return;
    }
    if (state.currentJobId === jobId) {
      if (state.pollTimer) clearInterval(state.pollTimer);
      resetResultPanels();
    }
    await loadHistory();
  } catch (err) {
    alert(`Gagal terhubung ke server: ${err.message}`);
  }
}

async function deleteAllJobs() {
  if (!window.confirm("Hapus SEMUA riwayat pemindaian (kecuali yang sedang berjalan)? Tindakan ini tidak bisa dibatalkan.")) return;
  try {
    const res = await api("/api/scans", { method: "DELETE" });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Gagal menghapus riwayat.");
      return;
    }
    const data = await res.json();
    resetResultPanels();
    await loadHistory();
    if (data.skipped_active) {
      alert(`${data.deleted} riwayat dihapus. ${data.skipped_active} pemindaian yang masih berjalan dilewati.`);
    }
  } catch (err) {
    alert(`Gagal terhubung ke server: ${err.message}`);
  }
}

// Satu pendengar klik untuk semua tombol dinamis (aman untuk CSP, tanpa onclick inline)
document.addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-action]");
  if (!btn || btn.disabled) return;
  const { action, id, key } = btn.dataset;
  if (action === "open") inspectJob(id);
  else if (action === "stop" && typeof stopScanById === "function") stopScanById(id);
  else if (action === "delete") deleteJob(id);
  else if (action === "solution") focusSolution(key);
  else if (action === "copy") copySnippet(key);
});

els.refreshHistoryBtn.addEventListener("click", loadHistory);

els.deleteAllBtn.addEventListener("click", deleteAllJobs);
