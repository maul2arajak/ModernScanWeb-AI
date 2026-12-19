// Memulai scan, memantau statusnya (polling), dan memuat detail hasil.

async function loadScanDetail(jobId) {
  const res = await api(`/api/scans/${jobId}`);
  if (!res.ok) return null;
  const data = await res.json();

  state.currentJobId = jobId;
  state.currentJobStatus = data.status;
  setStatus(data.status);
  if (data.status === "queued" || data.status === "running") {
    els.findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">Sedang memeriksa target... Mohon tunggu hingga selesai.</td></tr>';
  } else if ((data.status === "failed" || data.status === "timeout") && (data.status === "failed" || !data.findings || data.findings.length === 0)) {
    const errMsg = data.error_output || (data.status === "timeout" ? "Waktu pemindaian habis." : "Pemindaian gagal dijalankan.");
    els.findingsBody.innerHTML = `<tr><td colspan="5" class="empty-cell">Gagal: ${escapeHtml(errMsg)}</td></tr>`;
    els.solutionsContainer.innerHTML = '<p class="empty-note">Periksa kembali URL target atau koneksi internet/lab lokal Anda.</p>';
  } else {
    renderFindingsAndSolutions(data.findings);
  }

  const combined = [data.raw_output, data.error_output ? `[STDERR]\n${data.error_output}` : ""]
    .filter(Boolean)
    .join("\n");
  state.lastRawOutput = combined || "(Menunggu hasil dari mesin ModernScanWeb...)";
  if (els.outputBox) els.outputBox.textContent = state.lastRawOutput;

  els.downloadHtmlBtn.disabled = !data.has_html_report;
  els.downloadJsonBtn.disabled = !data.has_json_report;
  els.downloadTxtBtn.disabled = !combined;
  els.downloadCsvBtn.disabled = data.status !== "completed";
  els.downloadSarifBtn.disabled = data.status !== "completed";
  if (els.downloadSiemBtn) els.downloadSiemBtn.disabled = data.status !== "completed";
  renderSummary(data);
  renderCoverage(data);
  loadCategories(data);
  if (typeof syncAiForScan === "function") syncAiForScan(data);
  return data;
}

function startPolling(jobId) {
  if (state.pollTimer) clearInterval(state.pollTimer);
  state.pollTimer = setInterval(async () => {
    const data = await loadScanDetail(jobId);
    if (!data) return;
    if (["completed", "failed", "timeout"].includes(data.status)) {
      clearInterval(state.pollTimer);
      els.scanBtn.disabled = false;
      loadHistory();
    }
  }, 2000);
}

els.scanForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  els.scanBtn.disabled = true;
  setStatus("queued");
  if (els.outputBox) els.outputBox.textContent = "Mengirim permintaan pemeriksaan ke server ModernScanWeb...";
  els.findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">Sedang memeriksa target...</td></tr>';

  try {
    const rawHeaders = els.authHeadersInput ? els.authHeadersInput.value : "";
    const customHeaders = rawHeaders
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const cookieVal = els.authCookieInput ? els.authCookieInput.value.trim() : "";

    const payload = {
      target: els.targetInput.value.trim(),
      mode: els.modeSelect.value,
      builtin_only: els.builtinOnly.checked,
      authorized: els.authorizedCheck.checked,
      no_dns: els.noDnsCheck.checked,
      cookie: cookieVal || null,
      custom_headers: customHeaders,
    };
    const res = await api("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = Array.isArray(data.detail)
        ? data.detail.map((d) => d.msg || JSON.stringify(d)).join("; ")
        : (data.detail || `Server mengembalikan status HTTP ${res.status}.`);
      setStatus("failed");
      if (els.outputBox) els.outputBox.textContent = `Error: ${msg}`;
      els.findingsBody.innerHTML = `<tr><td colspan="5" class="empty-cell">Gagal: ${escapeHtml(msg)}</td></tr>`;
      els.scanBtn.disabled = false;
      return;
    }
    if (els.outputBox) els.outputBox.textContent = `ID Tugas: ${data.id}\nStatus: ${data.status}\nMenjalankan pemeriksaan...`;
    loadHistory();
    startPolling(data.id);
  } catch (err) {
    setStatus("failed");
    if (els.outputBox) els.outputBox.textContent = `Gagal terhubung ke server: ${err.message}`;
    els.findingsBody.innerHTML = `<tr><td colspan="5" class="empty-cell">Terjadi kesalahan: ${escapeHtml(err.message)}</td></tr>`;
    els.scanBtn.disabled = false;
  }
});
