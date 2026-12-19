// Asisten Analisis AI (Gemini BYOK): pengaturan key, analisis terstruktur, triage 1-klik, dan chat hasil scan.

const AI_LS_KEY = "msw_gemini_api_key";
const AI_LS_MODEL = "msw_gemini_model";
const AI_LS_STORAGE = "msw_gemini_storage_mode";
const AI_LS_CHAT_FONT = "msw_ai_chat_font";

function getBrowserApiKey() {
  try {
    return (localStorage.getItem(AI_LS_KEY) || "").trim();
  } catch (_) {
    return "";
  }
}

function setBrowserApiKey(key) {
  try {
    if (key) {
      localStorage.setItem(AI_LS_KEY, key);
    } else {
      localStorage.removeItem(AI_LS_KEY);
    }
  } catch (_) {}
}

function getSelectedModel() {
  try {
    const saved = localStorage.getItem(AI_LS_MODEL);
    if (saved) return saved;
  } catch (_) {}
  return els.aiModelSelect?.value || "gemini-3.5-flash-lite";
}

function setSelectedModel(model) {
  try {
    if (model) localStorage.setItem(AI_LS_MODEL, model);
  } catch (_) {}
  if (els.aiModelSelect && model) {
    const exists = Array.from(els.aiModelSelect.options).some((o) => o.value === model);
    if (exists) els.aiModelSelect.value = model;
  }
}

function getStorageModePref() {
  try {
    return localStorage.getItem(AI_LS_STORAGE) || (state.aiServerConfigured ? "server" : "browser");
  } catch (_) {
    return "browser";
  }
}

function setStorageModePref(mode) {
  try {
    localStorage.setItem(AI_LS_STORAGE, mode === "server" ? "server" : "browser");
  } catch (_) {}
}

function maskKeyClient(key) {
  if (!key) return "";
  if (key.length <= 10) return "*".repeat(key.length);
  return `${key.slice(0, 4)}...${key.slice(-4)}`;
}

function hasAnyAiKey() {
  return Boolean(getBrowserApiKey() || state.aiServerConfigured);
}

function buildAiHeaders(extra = {}) {
  const headers = { ...extra };
  const browserKey = getBrowserApiKey();
  if (browserKey) {
    headers["X-Gemini-Api-Key"] = browserKey;
  }
  return headers;
}

function showAiModalFeedback(message, type = "info") {
  if (!els.aiSettingsFeedback) return;
  els.aiSettingsFeedback.textContent = message;
  els.aiSettingsFeedback.className = `ai-feedback ai-feedback-${type}`;
  els.aiSettingsFeedback.classList.remove("hidden");
}

function hideAiModalFeedback() {
  if (!els.aiSettingsFeedback) return;
  els.aiSettingsFeedback.classList.add("hidden");
}

function updateAiStatusUi() {
  const browserKey = getBrowserApiKey();
  const ready = hasAnyAiKey();

  if (els.aiStatusDot) {
    els.aiStatusDot.classList.toggle("is-active", ready);
  }
  if (els.aiKeyBadge) {
    if (browserKey) {
      els.aiKeyBadge.textContent = `KEY BROWSER (${maskKeyClient(browserKey)})`;
      els.aiKeyBadge.className = "badge st-completed";
    } else if (state.aiServerConfigured) {
      const srcLabel = state.aiServerSource === "env" ? ".ENV" : "LOKAL";
      els.aiKeyBadge.textContent = `KEY ${srcLabel} (${state.aiServerMaskedKey || "AKTIF"})`;
      els.aiKeyBadge.className = "badge st-completed";
    } else {
      els.aiKeyBadge.textContent = "KEY BELUM DIATUR";
      els.aiKeyBadge.className = "badge st-idle";
    }
  }

  const isFailedEmpty =
    ["failed", "cancelled"].includes(state.currentJobStatus) && (state.lastFindings || []).length === 0;
  const scanAnalyzable = Boolean(
    state.currentJobId &&
    state.currentJobStatus &&
    !["queued", "running"].includes(state.currentJobStatus) &&
    !isFailedEmpty
  );
  if (els.aiAnalyzeBtn) {
    els.aiAnalyzeBtn.disabled = !scanAnalyzable || state.aiBusy;
  }
  if (els.aiReanalyzeBtn) {
    els.aiReanalyzeBtn.disabled = !scanAnalyzable || state.aiBusy;
  }
  if (els.aiChatSendBtn) {
    els.aiChatSendBtn.disabled = !scanAnalyzable || state.aiBusy;
  }
}

async function loadAiStatus() {
  try {
    const res = await api("/api/ai/status");
    if (!res.ok) return;
    const data = await res.json();
    state.aiServerConfigured = Boolean(data.server_key_configured);
    state.aiServerSource = data.source || "none";
    state.aiServerMaskedKey = data.masked_key || null;

    const validIds = new Set();
    if (els.aiModelSelect && Array.isArray(data.models) && data.models.length) {
      data.models.forEach((m) => validIds.add(m.id));
      els.aiModelSelect.innerHTML = data.models
        .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.label)}</option>`)
        .join("");
    }
    const storedModel = getSelectedModel();
    const fallbackModel = data.default_model || "gemini-3.5-flash-lite";
    const resolvedModel = validIds.size === 0 || validIds.has(storedModel) ? storedModel : fallbackModel;
    setSelectedModel(resolvedModel);
  } catch (_) {}
  updateAiStatusUi();
}

function openAiSettingsModal() {
  if (!els.aiSettingsModal) return;
  hideAiModalFeedback();
  const browserKey = getBrowserApiKey();
  const prefStorage = browserKey ? "browser" : (state.aiServerConfigured ? "server" : getStorageModePref());
  if (els.aiStorageMode) els.aiStorageMode.value = prefStorage;
  if (els.aiKeyInput) {
    els.aiKeyInput.type = "password";
    els.aiKeyInput.value = browserKey || "";
    els.aiKeyInput.placeholder = state.aiServerConfigured && !browserKey
      ? `Key tersimpan di server lokal (${state.aiServerMaskedKey || "aktif"}). Isi untuk mengganti.`
      : "Tempel API Key Anda di sini (contoh: AIzaSy...)";
  }
  if (els.aiKeyRevealBtn) els.aiKeyRevealBtn.textContent = "Lihat";
  if (els.aiModelSelect) els.aiModelSelect.value = getSelectedModel();

  if (browserKey) {
    showAiModalFeedback(`Aktif dari browser (localStorage): ${maskKeyClient(browserKey)}`, "ok");
  } else if (state.aiServerConfigured) {
    const label = state.aiServerSource === "env" ? "variabel .env" : "file lokal database/.gemini_key";
    showAiModalFeedback(`Aktif dari ${label}: ${state.aiServerMaskedKey || "terpasang"}`, "ok");
  }

  els.aiSettingsModal.classList.remove("hidden");
  els.aiKeyInput?.focus();
}

function closeAiSettingsModal() {
  els.aiSettingsModal?.classList.add("hidden");
}

async function handleSaveAiSettings() {
  const rawKey = (els.aiKeyInput?.value || "").trim();
  const storageMode = els.aiStorageMode?.value || "browser";
  const model = els.aiModelSelect?.value || "gemini-3.5-flash-lite";

  setSelectedModel(model);
  setStorageModePref(storageMode);

  if (!rawKey) {
    if (hasAnyAiKey()) {
      showAiModalFeedback(`Model diubah ke ${model}. API Key yang ada tetap dipertahankan.`, "ok");
      updateAiStatusUi();
      return;
    }
    showAiModalFeedback("Tempel Gemini API Key terlebih dahulu sebelum menyimpan.", "error");
    return;
  }

  if (rawKey.length < 16 || /\s/.test(rawKey)) {
    showAiModalFeedback("Format API Key tidak valid (minimal 16 karakter tanpa spasi).", "error");
    return;
  }

  if (storageMode === "browser") {
    setBrowserApiKey(rawKey);
    showAiModalFeedback(
      `API Key (${maskKeyClient(rawKey)}) disimpan di browser ini saja (localStorage). Siap dipakai!`,
      "ok"
    );
    updateAiStatusUi();
    return;
  }

  // Simpan ke file lokal server (database/.gemini_key)
  try {
    els.aiSaveKeyBtn.disabled = true;
    const res = await api("/api/ai/key", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ api_key: rawKey, model }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      showAiModalFeedback(data.detail || "Gagal menyimpan API key ke server lokal.", "error");
      return;
    }
    setBrowserApiKey(""); // hindari duplikasi dengan localStorage
    state.aiServerConfigured = Boolean(data.server_key_configured);
    state.aiServerSource = data.source || "local_file";
    state.aiServerMaskedKey = data.masked_key || maskKeyClient(rawKey);
    if (els.aiKeyInput) els.aiKeyInput.value = "";
    showAiModalFeedback(data.message || "API Key berhasil disimpan di server lokal.", "ok");
    updateAiStatusUi();
  } catch (err) {
    showAiModalFeedback(`Gagal terhubung ke server lokal: ${err.message}`, "error");
  } finally {
    els.aiSaveKeyBtn.disabled = false;
  }
}

async function handleTestAiConnection() {
  const inputKey = (els.aiKeyInput?.value || "").trim();
  const model = els.aiModelSelect?.value || getSelectedModel();
  if (!inputKey && !hasAnyAiKey()) {
    showAiModalFeedback("Tempel API Key Gemini terlebih dahulu untuk diuji.", "error");
    return;
  }

  try {
    els.aiTestKeyBtn.disabled = true;
    showAiModalFeedback(`Menguji koneksi ke Gemini (${model})...`, "info");
    const res = await api("/api/ai/test", {
      method: "POST",
      headers: buildAiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ api_key: inputKey || null, model }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 404) {
        try {
          const mRes = await api("/api/ai/models", {
            method: "POST",
            headers: buildAiHeaders({ "Content-Type": "application/json" }),
            body: JSON.stringify({ api_key: inputKey || null }),
          });
          if (mRes.ok) {
            const mData = await mRes.json();
            if (els.aiModelSelect && Array.isArray(mData.models) && mData.models.length) {
              els.aiModelSelect.innerHTML = mData.models
                .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.label)}</option>`)
                .join("");
              setSelectedModel(mData.models[0].id);
            }
          }
        } catch (_) {}
      }
      showAiModalFeedback(data.detail || "Pengujian API Key gagal.", "error");
      return;
    }
    if (els.aiModelSelect && Array.isArray(data.models) && data.models.length) {
      els.aiModelSelect.innerHTML = data.models
        .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.label)}</option>`)
        .join("");
      const validIds = new Set(data.models.map((m) => m.id));
      const nextModel = validIds.has(model) ? model : data.models[0].id;
      setSelectedModel(nextModel);
    }
    showAiModalFeedback(data.message || "Koneksi Gemini berhasil!", "ok");
  } catch (err) {
    showAiModalFeedback(`Gagal menguji koneksi: ${err.message}`, "error");
  } finally {
    els.aiTestKeyBtn.disabled = false;
  }
}

async function handleDeleteAiKey() {
  setBrowserApiKey("");
  if (els.aiKeyInput) els.aiKeyInput.value = "";

  if (state.aiServerConfigured && state.aiServerSource === "local_file") {
    try {
      els.aiDeleteKeyBtn.disabled = true;
      const res = await api("/api/ai/key", { method: "DELETE" });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        state.aiServerConfigured = Boolean(data.server_key_configured);
        state.aiServerSource = data.source || "none";
        state.aiServerMaskedKey = data.masked_key || null;
      }
    } catch (_) {
    } finally {
      els.aiDeleteKeyBtn.disabled = false;
    }
  }

  if (state.aiServerConfigured && state.aiServerSource === "env") {
    showAiModalFeedback(
      "Key browser/lokal dihapus, tetapi GEMINI_API_KEY di file .env server masih aktif.",
      "info"
    );
  } else {
    showAiModalFeedback("API Key telah dihapus dari pengaturan.", "info");
  }
  updateAiStatusUi();
}

// ---------------------------------------------------------------------------
// Render Hasil Analisis AI Terstruktur
// ---------------------------------------------------------------------------

function postureClass(posture) {
  const map = {
    Kritis: "sev-CRITICAL",
    Tinggi: "sev-HIGH",
    Sedang: "sev-MEDIUM",
    Rendah: "sev-LOW",
    Baik: "st-completed",
  };
  return map[posture] || "sev-INFO";
}

function verdictMeta(verdict) {
  if (verdict === "valid") {
    return { label: "Valid / Berisiko Nyata", cls: "ai-verdict-valid" };
  }
  if (verdict === "likely_false_positive") {
    return { label: "Kemungkinan False Positive", cls: "ai-verdict-fp" };
  }
  return { label: "Perlu Verifikasi Manual", cls: "ai-verdict-manual" };
}

function triageLabel(status) {
  const map = {
    open: "Open",
    in_progress: "In Progress",
    fixed: "Fixed",
    false_positive: "False Positive",
    accepted_risk: "Accepted Risk",
  };
  return map[status] || status;
}

function renderAiAnalysis(payload) {
  if (!els.aiAnalysisContainer) return;
  const a = payload?.analysis;
  if (!a) return;

  state.aiAnalysisData = payload;
  if (els.aiAnalyzeBtn) els.aiAnalyzeBtn.classList.add("hidden");
  if (els.aiReanalyzeBtn) els.aiReanalyzeBtn.classList.remove("hidden");
  if (els.aiChatSection) els.aiChatSection.classList.remove("hidden");

  const stackChips = (a.detected_stack || []).length
    ? a.detected_stack.map((s) => `<span class="ai-stack-chip">${escapeHtml(s)}</span>`).join("")
    : '<span class="muted">Tidak terdeteksi secara eksplisit dari bukti scan</span>';

  const prioritiesHtml = (a.top_priorities || []).length
    ? a.top_priorities
        .map(
          (p, idx) => `
          <div class="ai-priority-card">
            <div class="ai-priority-head">
              <span class="ai-rank-badge">#${escapeHtml(p.rank || idx + 1)}</span>
              <strong>${escapeHtml(p.title)}</strong>
            </div>
            <p class="ai-meta-line"><strong>Dampak:</strong> ${escapeHtml(p.impact)}</p>
            <p class="ai-meta-line"><strong>Alasan Prioritas:</strong> ${escapeHtml(p.why_now)}</p>
            <p class="ai-meta-line"><strong>Langkah Perbaikan:</strong> ${escapeHtml(p.concrete_fix)}</p>
            ${
              p.code_snippet
                ? `<div class="ai-snippet-wrap">
                     <div class="ai-snippet-bar">
                       <span>Contoh Konfigurasi / Kode</span>
                       <button class="btn btn-sm" type="button" data-action="copy-ai-code" data-target="ai-prio-code-${idx}">Salin Kode</button>
                     </div>
                     <pre id="ai-prio-code-${idx}" class="code">${escapeHtml(p.code_snippet)}</pre>
                   </div>`
                : ""
            }
          </div>`
        )
        .join("")
    : '<p class="muted">Tidak ada prioritas perbaikan mendesak pada hasil pemindaian ini.</p>';

  const chainsHtml = (a.attack_chains || []).length
    ? `<div class="ai-block">
         <h3>Korelasi Risiko (Attack Chain)</h3>
         <div class="ai-chain-list">
           ${a.attack_chains
             .map(
               (c) => `
               <div class="ai-chain-card">
                 <strong>${escapeHtml(c.title)}</strong>
                 ${
                   (c.involved_findings || []).length
                     ? `<div class="ai-chip-row">${c.involved_findings
                         .map((x) => `<span class="ai-chain-tag">${escapeHtml(x)}</span>`)
                         .join("")}</div>`
                     : ""
                 }
                 <p class="ai-meta-line"><strong>Skenario Risiko:</strong> ${escapeHtml(c.scenario)}</p>
                 <p class="ai-meta-line"><strong>Mitigasi Utama:</strong> ${escapeHtml(c.mitigation)}</p>
               </div>`
             )
             .join("")}
         </div>
       </div>`
    : "";

  const findingById = new Map((state.lastFindings || []).map((f) => [String(f.id), f]));
  const assessmentsHtml = (a.finding_assessments || []).length
    ? `<div class="ai-block">
         <h3>Validasi Akurasi &amp; Rekomendasi Triage per Temuan</h3>
         <div class="ai-assessment-list">
           ${a.finding_assessments
             .map((item) => {
               const ref = findingById.get(String(item.finding_id));
               const v = verdictMeta(item.verdict);
               const refTitle = ref
                 ? `[${ref.severity}] ${ref.module} — ${ref.detail.slice(0, 140)}${ref.detail.length > 140 ? "..." : ""}`
                 : `Temuan #${item.finding_id}`;
               const currentTriage = ref?.triage_status || "open";
               const alreadyMatched = ref && currentTriage === item.suggested_triage;
               return `
                 <div class="ai-assessment-card">
                   <div class="ai-assessment-head">
                     <div class="ai-assessment-badges">
                       <span class="ai-verdict-pill ${v.cls}">${escapeHtml(v.label)}</span>
                       <span class="ai-conf-pill">Keyakinan: ${escapeHtml(item.confidence)}</span>
                     </div>
                     ${
                       ref
                         ? `<button
                              class="btn btn-sm"
                              type="button"
                              data-action="apply-ai-triage"
                              data-finding-id="${escapeHtml(item.finding_id)}"
                              data-triage="${escapeHtml(item.suggested_triage)}"
                              data-reason="${escapeHtml(item.reason.slice(0, 350))}"
                              ${alreadyMatched ? "disabled" : ""}
                            >${
                              alreadyMatched
                                ? `Triage Sudah ${escapeHtml(triageLabel(item.suggested_triage))}`
                                : `Terapkan Triage: ${escapeHtml(triageLabel(item.suggested_triage))}`
                            }</button>`
                         : ""
                     }
                   </div>
                   <div class="ai-ref-title">${escapeHtml(refTitle)}</div>
                   <p class="ai-meta-line"><strong>Analisis AI:</strong> ${escapeHtml(item.reason)}</p>
                   ${
                     item.tailored_fix
                       ? `<p class="ai-meta-line"><strong>Saran Spesifik:</strong> ${escapeHtml(item.tailored_fix)}</p>`
                       : ""
                   }
                 </div>`;
             })
             .join("")}
         </div>
       </div>`
    : "";

  const manualHtml = (a.manual_verification_checklist || []).length
    ? `<div class="ai-block">
         <h3>Checklist Verifikasi Manual (Area di Luar Cakupan Scanner Otomatis)</h3>
         <div class="ai-manual-grid">
           ${a.manual_verification_checklist
             .map(
               (m) => `
               <div class="ai-manual-card">
                 <strong>${escapeHtml(m.area)}</strong>
                 <p class="ai-meta-line">${escapeHtml(m.what_to_check)}</p>
                 <p class="muted" style="margin:4px 0 0;font-size:13px;"><em>Cara cek:</em> ${escapeHtml(m.how_to_test)}</p>
               </div>`
             )
             .join("")}
         </div>
       </div>`
    : "";

  els.aiAnalysisContainer.innerHTML = `
    <div class="ai-meta-strip">
      <div class="ai-meta-item">
        <span class="ai-meta-label">Postur Risiko</span>
        <span class="badge ${postureClass(a.risk_posture)}">${escapeHtml(a.risk_posture)}</span>
      </div>
      <div class="ai-meta-item">
        <span class="ai-meta-label">Model</span>
        <strong>${escapeHtml(payload.model || "-")}</strong>
      </div>
      <div class="ai-meta-item">
        <span class="ai-meta-label">Sumber</span>
        <strong>${payload.cached ? "Cache Lokal (Hemat Kuota)" : "Analisis Baru"}</strong>
      </div>
      <div class="ai-meta-item">
        <span class="ai-meta-label">Proteksi Privasi</span>
        <strong>${Number(payload.redacted_count || 0)} pola sensitif disensor</strong>
      </div>
      <div class="ai-meta-item">
        <span class="ai-meta-label">Waktu</span>
        <strong>${escapeHtml(formatDate(payload.generated_at))}</strong>
      </div>
    </div>

    <div class="ai-summary-box">
      <h3>Ringkasan Eksekutif</h3>
      <p>${escapeHtml(a.executive_summary)}</p>
      <div class="ai-stack-row">
        <span class="ai-meta-label">Teknologi Terdeteksi:</span>
        ${stackChips}
      </div>
    </div>

    <div class="ai-block">
      <h3>Prioritas Perbaikan Teratas</h3>
      <div class="ai-priority-list">${prioritiesHtml}</div>
    </div>

    ${chainsHtml}
    ${assessmentsHtml}
    ${manualHtml}

    <p class="ai-disclaimer">${escapeHtml(a.disclaimer)}</p>
  `;
}

function refreshAiTriageButtons() {
  if (!state.aiAnalysisData || state.aiAnalysisJobId !== state.currentJobId) return;
  const findingById = new Map((state.lastFindings || []).map((f) => [String(f.id), f]));
  document.querySelectorAll('button[data-action="apply-ai-triage"]').forEach((btn) => {
    const ref = findingById.get(String(btn.dataset.findingId));
    if (!ref) return;
    const suggested = btn.dataset.triage || "open";
    const matched = (ref.triage_status || "open") === suggested;
    btn.disabled = matched;
    btn.textContent = matched
      ? `Triage Sudah ${triageLabel(suggested)}`
      : `Terapkan Triage: ${triageLabel(suggested)}`;
  });
}

async function syncAiForScan(scanData) {
  if (!scanData || !scanData.id) {
    resetAiPanel();
    return;
  }

  const targetJobId = scanData.id;
  const isFailedEmpty =
    ["failed", "cancelled"].includes(scanData.status) && (!scanData.findings || scanData.findings.length === 0);
  const finished = !["queued", "running"].includes(scanData.status);
  updateAiStatusUi();

  if (els.aiChatTargetPill) {
    if (scanData.target) {
      els.aiChatTargetPill.textContent = scanData.target;
      els.aiChatTargetPill.classList.remove("hidden");
    } else {
      els.aiChatTargetPill.textContent = "";
      els.aiChatTargetPill.classList.add("hidden");
    }
  }

  if (!finished || isFailedEmpty) {
    if (state.aiAnalysisJobId !== targetJobId || isFailedEmpty) {
      state.aiAnalysisJobId = targetJobId;
      state.aiAnalysisData = null;
      state.aiChatHistory = [];
      resetAiChatView();
      renderChatMessages();
      if (els.aiAnalyzeBtn) els.aiAnalyzeBtn.classList.remove("hidden");
      if (els.aiReanalyzeBtn) els.aiReanalyzeBtn.classList.add("hidden");
      if (els.aiChatSection) els.aiChatSection.classList.add("hidden");
      if (els.aiAnalysisContainer) {
        els.aiAnalysisContainer.innerHTML = isFailedEmpty
          ? `<p class="empty-note">Pemindaian ini ${
              scanData.status === "cancelled" ? "dihentikan" : "gagal"
            } tanpa temuan sehingga analisis AI dinonaktifkan untuk menghemat kuota API Anda.</p>`
          : '<p class="empty-note">Menunggu pemindaian selesai sebelum analisis AI dapat dijalankan.</p>';
      }
    }
    return;
  }

  // Jangan fetch ulang terus-menerus jika job yang sama sudah dimuat
  if (state.aiAnalysisJobId === targetJobId && state.aiAnalysisData) {
    if (els.aiChatSection) els.aiChatSection.classList.remove("hidden");
    refreshAiTriageButtons();
    return;
  }

  state.aiAnalysisJobId = targetJobId;
  state.aiAnalysisData = null;
  state.aiChatHistory = [];
  renderChatMessages();
  if (els.aiChatSection) els.aiChatSection.classList.remove("hidden");
  if (els.aiAnalyzeBtn) els.aiAnalyzeBtn.classList.remove("hidden");
  if (els.aiReanalyzeBtn) els.aiReanalyzeBtn.classList.add("hidden");

  try {
    const res = await api(`/api/ai/scans/${encodeURIComponent(targetJobId)}`);
    // Cegah race condition jika pengguna sudah pindah ke scan lain sebelum respons tiba
    if (state.currentJobId !== targetJobId) return;
    if (res.ok) {
      const cached = await res.json();
      if (state.currentJobId !== targetJobId) return;
      if (cached.available && cached.analysis) {
        renderAiAnalysis(cached);
        return;
      }
    }
  } catch (_) {}

  if (state.currentJobId !== targetJobId) return;
  if (els.aiAnalysisContainer) {
    els.aiAnalysisContainer.innerHTML =
      '<p class="empty-note">Belum ada analisis AI untuk hasil scan ini. Klik <strong>Analisis dengan AI</strong> di kanan atas untuk mengecek potensi <em>false positive</em>, korelasi risiko, dan solusi spesifik stack.</p>';
  }
}

function resetAiPanel() {
  state.aiAnalysisJobId = null;
  state.aiAnalysisData = null;
  state.aiChatHistory = [];
  resetAiChatView();
  if (els.aiChatTargetPill) {
    els.aiChatTargetPill.textContent = "";
    els.aiChatTargetPill.classList.add("hidden");
  }
  if (els.aiAnalyzeBtn) els.aiAnalyzeBtn.classList.remove("hidden");
  if (els.aiReanalyzeBtn) els.aiReanalyzeBtn.classList.add("hidden");
  if (els.aiChatSection) els.aiChatSection.classList.add("hidden");
  if (els.aiAnalysisContainer) {
    els.aiAnalysisContainer.innerHTML =
      '<p class="empty-note">Pilih atau jalankan pemindaian terlebih dahulu, lalu klik <strong>Analisis dengan AI</strong> untuk validasi <em>false positive</em>, korelasi risiko, urutan prioritas, dan solusi spesifik stack target.</p>';
  }
  renderChatMessages();
  updateAiStatusUi();
}

async function runAiAnalysis(force = false) {
  if (!state.currentJobId || state.aiBusy) return;
  if (!hasAnyAiKey()) {
    openAiSettingsModal();
    showAiModalFeedback("Tempel Gemini API Key milik Anda terlebih dahulu untuk memulai analisis AI.", "info");
    return;
  }

  const targetJobId = state.currentJobId;
  const model = getSelectedModel();
  state.aiBusy = true;
  updateAiStatusUi();
  if (els.aiAnalysisContainer) {
    els.aiAnalysisContainer.innerHTML = `
      <div class="ai-loading">
        <strong>Menganalisis hasil pemindaian dengan ${escapeHtml(model)}...</strong>
        <p class="muted" style="margin:6px 0 0;">Menyensor data sensitif, memvalidasi potensi false positive, mencari korelasi risiko, dan menyusun solusi spesifik stack.</p>
      </div>`;
  }

  try {
    const res = await api(`/api/ai/scans/${encodeURIComponent(targetJobId)}/analyze`, {
      method: "POST",
      headers: buildAiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ model, force }),
    });
    const data = await res.json().catch(() => ({}));
    if (state.currentJobId !== targetJobId) return;
    if (!res.ok) {
      if (els.aiAnalysisContainer) {
        els.aiAnalysisContainer.innerHTML = `<div class="ai-feedback ai-feedback-error">${escapeHtml(
          data.detail || `Gagal menjalankan analisis AI (HTTP ${res.status}).`
        )}</div>`;
      }
      return;
    }
    renderAiAnalysis(data);
  } catch (err) {
    if (state.currentJobId !== targetJobId) return;
    if (els.aiAnalysisContainer) {
      els.aiAnalysisContainer.innerHTML = `<div class="ai-feedback ai-feedback-error">Gagal terhubung ke server: ${escapeHtml(
        err.message
      )}</div>`;
    }
  } finally {
    state.aiBusy = false;
    updateAiStatusUi();
  }
}

// ---------------------------------------------------------------------------
// Chat Interaktif Hasil Scan (XSS-Safe Markdown-Lite Renderer)
// ---------------------------------------------------------------------------

function formatInlineLine(rawLine) {
  // Pisahkan inline `code` terlebih dahulu agar **bold** / *italic* di dalam kode tidak rusak
  const segments = String(rawLine || "").split(/(`[^`]+`)/g);
  return segments
    .map((seg) => {
      if (seg.startsWith("`") && seg.endsWith("`") && seg.length >= 2) {
        return `<code class="ai-inline-code">${escapeHtml(seg.slice(1, -1))}</code>`;
      }
      return escapeHtml(seg)
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/(^|[\s(])\*([^*\n]+)\*(?=$|[\s.,;:!?)])/g, "$1<em>$2</em>");
    })
    .join("");
}

function formatInlineSafe(rawText) {
  const lines = String(rawText || "").split(/\r?\n/);
  const htmlLines = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const headingMatch = line.match(/^\s*#{1,4}\s+(.+)$/);
    if (headingMatch) {
      htmlLines.push(`<div class="ai-md-h">${formatInlineLine(headingMatch[1])}</div>`);
      continue;
    }
    const bulletMatch = line.match(/^\s*[-*]\s+(.+)$/);
    if (bulletMatch) {
      htmlLines.push(`<div class="ai-md-li"><span class="ai-md-dot">&bull;</span><span>${formatInlineLine(bulletMatch[1])}</span></div>`);
      continue;
    }
    if (!line.trim()) {
      htmlLines.push('<div class="ai-md-gap"></div>');
      continue;
    }
    htmlLines.push(`<div class="ai-md-p">${formatInlineLine(line)}</div>`);
  }
  return htmlLines.join("");
}

// ---------------------------------------------------------------------------
// Kontrol Tampilan Chat AI: Normal, Kotak Mengambang, Minimize, & Layar Penuh
// ---------------------------------------------------------------------------

const SVG_EXPAND_PATHS =
  '<polyline points="9 3 3 3 3 9"></polyline><line x1="3" y1="3" x2="10" y2="10"></line>' +
  '<polyline points="15 21 21 21 21 15"></polyline><line x1="21" y1="21" x2="14" y2="14"></line>';
const SVG_COLLAPSE_PATHS =
  '<polyline points="4 14 10 14 10 20"></polyline><line x1="3" y1="21" x2="10" y2="14"></line>' +
  '<polyline points="20 10 14 10 14 4"></polyline><line x1="21" y1="3" x2="14" y2="10"></line>';

let aiChatPrevMode = "normal"; // normal | floating

function getSavedChatFontSize() {
  try {
    const val = parseInt(localStorage.getItem(AI_LS_CHAT_FONT) || "15", 10);
    if (!Number.isNaN(val) && val >= 13 && val <= 21) return val;
  } catch (_) {}
  return 15;
}

function applyChatFontSize(size) {
  const clamped = Math.max(13, Math.min(21, size));
  try {
    localStorage.setItem(AI_LS_CHAT_FONT, String(clamped));
  } catch (_) {}
  if (els.aiChatSection) {
    els.aiChatSection.style.setProperty("--ai-chat-font", `${clamped}px`);
  }
  if (els.aiChatFontDecBtn) els.aiChatFontDecBtn.disabled = clamped <= 13;
  if (els.aiChatFontIncBtn) els.aiChatFontIncBtn.disabled = clamped >= 21;
}

function updateAiChatViewButtons() {
  if (!els.aiChatSection) return;
  const isFull = els.aiChatSection.classList.contains("is-fullscreen");
  const isFloating = els.aiChatSection.classList.contains("is-floating");
  const isMin = els.aiChatSection.classList.contains("is-minimized");

  if (els.aiChatExpandIcon) {
    els.aiChatExpandIcon.innerHTML = isFull ? SVG_COLLAPSE_PATHS : SVG_EXPAND_PATHS;
  }
  if (els.aiChatExpandLabel) {
    els.aiChatExpandLabel.textContent = isFull ? "Perkecil" : "Layar Penuh";
  }
  if (els.aiChatExpandBtn) {
    els.aiChatExpandBtn.title = isFull
      ? "Keluar dari layar penuh (Esc)"
      : "Perbesar area percakapan ke layar penuh";
  }
  if (els.aiChatDockBtn) {
    els.aiChatDockBtn.classList.toggle("is-active", isFloating);
    els.aiChatDockBtn.title = isFloating
      ? "Kembalikan kotak chat ke dalam halaman"
      : "Ubah jadi kotak mengambang (tetap terlihat saat scroll)";
  }
  if (els.aiChatMinimizeBtn) {
    els.aiChatMinimizeBtn.classList.toggle("is-active", isMin);
    els.aiChatMinimizeBtn.title = isMin
      ? "Tampilkan kembali isi percakapan"
      : "Kecilkan / lipat kotak percakapan";
  }
}

function setAiChatMode(mode) {
  if (!els.aiChatSection) return;
  const isFull = mode === "fullscreen";
  const isFloating = mode === "floating";

  if (isFull && !els.aiChatSection.classList.contains("is-fullscreen")) {
    aiChatPrevMode = els.aiChatSection.classList.contains("is-floating") ? "floating" : "normal";
  }

  els.aiChatSection.classList.toggle("is-fullscreen", isFull);
  els.aiChatSection.classList.toggle("is-floating", isFloating);
  if (isFull) {
    els.aiChatSection.classList.remove("is-minimized");
  }
  document.body.classList.toggle("ai-chat-lock-scroll", isFull);
  updateAiChatViewButtons();

  if (isFull || isFloating) {
    if (els.aiChatMessages) {
      els.aiChatMessages.scrollTop = els.aiChatMessages.scrollHeight;
    }
    if (isFull) els.aiChatInput?.focus();
  }
}

function setAiChatFullscreen(enabled) {
  setAiChatMode(enabled ? "fullscreen" : aiChatPrevMode);
}

function resetAiChatView() {
  aiChatPrevMode = "normal";
  if (els.aiChatSection) {
    els.aiChatSection.classList.remove("is-fullscreen", "is-floating", "is-minimized");
  }
  document.body.classList.remove("ai-chat-lock-scroll");
  updateAiChatViewButtons();
}

applyChatFontSize(getSavedChatFontSize());
updateAiChatViewButtons();

function renderSafeMarkdown(text, msgIdx) {
  const parts = String(text || "").split(/```([^\n`]*)\n?([\s\S]*?)```/g);
  let out = "";
  let codeCounter = 0;
  for (let i = 0; i < parts.length; i++) {
    if (i % 3 === 0) {
      if (parts[i]) out += formatInlineSafe(parts[i]);
    } else if (i % 3 === 1) {
      const lang = (parts[i] || "").trim() || "kode";
      const code = (parts[i + 1] || "").replace(/^\n+|\n+$/g, "");
      const codeId = `ai-chat-code-${msgIdx}-${codeCounter++}`;
      out += `
        <div class="ai-snippet-wrap">
          <div class="ai-snippet-bar">
            <span>${escapeHtml(lang)}</span>
            <button class="btn btn-sm" type="button" data-action="copy-ai-code" data-target="${codeId}">Salin</button>
          </div>
          <pre id="${codeId}" class="code">${escapeHtml(code)}</pre>
        </div>`;
      i++; // lewati isi kode yang sudah diproses
    }
  }
  return out;
}

function renderChatMessages() {
  if (!els.aiChatMessages) return;
  if (!state.aiChatHistory.length) {
    els.aiChatMessages.innerHTML =
      '<div class="ai-chat-empty">Ajukan pertanyaan spesifik tentang temuan di atas, atau klik salah satu pertanyaan cepat.</div>';
    return;
  }
  els.aiChatMessages.innerHTML = state.aiChatHistory
    .map((m, idx) => {
      const isUser = m.role === "user";
      return `
        <div class="ai-chat-bubble ${isUser ? "ai-chat-user" : "ai-chat-assistant"}">
          <div class="ai-chat-role">${isUser ? "Anda" : `Gemini (${escapeHtml(m.model || getSelectedModel())})`}</div>
          <div class="ai-chat-text">${isUser ? escapeHtml(m.content) : renderSafeMarkdown(m.content, idx)}</div>
        </div>`;
    })
    .join("");
  els.aiChatMessages.scrollTop = els.aiChatMessages.scrollHeight;
}

async function sendAiChatQuestion(questionText) {
  const q = (questionText || "").trim();
  if (!q || !state.currentJobId || state.aiBusy) return;
  if (!hasAnyAiKey()) {
    openAiSettingsModal();
    showAiModalFeedback("Tempel Gemini API Key milik Anda terlebih dahulu untuk memakai chat AI.", "info");
    return;
  }

  const targetJobId = state.currentJobId;
  // Filter pesan error & potong konten history agar selalu memenuhi batas payload server
  const historySnapshot = state.aiChatHistory
    .filter((m) => !m.isError)
    .slice(-8)
    .map((m) => ({ role: m.role, content: String(m.content || "").slice(0, 1500) }));

  state.aiChatHistory.push({ role: "user", content: q });
  renderChatMessages();
  if (els.aiChatInput) els.aiChatInput.value = "";

  const model = getSelectedModel();
  state.aiBusy = true;
  updateAiStatusUi();

  // Tampilkan indikator mengetik sementara
  const typingEl = document.createElement("div");
  typingEl.className = "ai-chat-bubble ai-chat-assistant ai-chat-typing";
  typingEl.textContent = `Gemini (${model}) sedang menyusun jawaban...`;
  els.aiChatMessages?.appendChild(typingEl);
  if (els.aiChatMessages) els.aiChatMessages.scrollTop = els.aiChatMessages.scrollHeight;

  try {
    const res = await api(`/api/ai/scans/${encodeURIComponent(targetJobId)}/chat`, {
      method: "POST",
      headers: buildAiHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ question: q, model, history: historySnapshot }),
    });
    const data = await res.json().catch(() => ({}));
    typingEl.remove();
    if (state.currentJobId !== targetJobId) return;
    if (!res.ok) {
      state.aiChatHistory.push({
        role: "assistant",
        model,
        isError: true,
        content: `Gagal memproses pertanyaan: ${data.detail || `HTTP ${res.status}`}`,
      });
    } else {
      state.aiChatHistory.push({
        role: "assistant",
        model: data.model || model,
        content: data.answer || "(Tidak ada jawaban)",
      });
    }
    renderChatMessages();
  } catch (err) {
    typingEl.remove();
    if (state.currentJobId !== targetJobId) return;
    state.aiChatHistory.push({
      role: "assistant",
      model,
      isError: true,
      content: `Gagal terhubung ke server lokal: ${err.message}`,
    });
    renderChatMessages();
  } finally {
    state.aiBusy = false;
    updateAiStatusUi();
  }
}

// ---------------------------------------------------------------------------
// Event Listeners (100% CSP-Strict, tanpa inline handler)
// ---------------------------------------------------------------------------

els.aiSettingsBtn?.addEventListener("click", openAiSettingsModal);
els.aiOpenSettingsInlineBtn?.addEventListener("click", openAiSettingsModal);
els.aiCloseModalBtn?.addEventListener("click", closeAiSettingsModal);

els.aiSettingsModal?.addEventListener("click", (e) => {
  if (e.target === els.aiSettingsModal) closeAiSettingsModal();
});

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  if (els.aiSettingsModal && !els.aiSettingsModal.classList.contains("hidden")) {
    closeAiSettingsModal();
    return;
  }
  if (els.aiChatSection && els.aiChatSection.classList.contains("is-fullscreen")) {
    setAiChatFullscreen(false);
  }
});

els.aiChatExpandBtn?.addEventListener("click", () => {
  const isFull = els.aiChatSection?.classList.contains("is-fullscreen");
  setAiChatFullscreen(!isFull);
});

els.aiChatDockBtn?.addEventListener("click", () => {
  const isFloating = els.aiChatSection?.classList.contains("is-floating");
  if (isFloating) {
    els.aiChatSection.classList.remove("is-minimized");
    setAiChatMode("normal");
  } else {
    els.aiChatSection.classList.remove("is-minimized");
    setAiChatMode("floating");
  }
});

els.aiChatMinimizeBtn?.addEventListener("click", () => {
  if (!els.aiChatSection) return;
  if (els.aiChatSection.classList.contains("is-fullscreen")) {
    setAiChatMode(aiChatPrevMode);
  }
  els.aiChatSection.classList.toggle("is-minimized");
  updateAiChatViewButtons();
});

els.aiChatFontDecBtn?.addEventListener("click", () => {
  applyChatFontSize(getSavedChatFontSize() - 1);
});

els.aiChatFontIncBtn?.addEventListener("click", () => {
  applyChatFontSize(getSavedChatFontSize() + 1);
});

els.aiKeyRevealBtn?.addEventListener("click", () => {
  if (!els.aiKeyInput) return;
  const hidden = els.aiKeyInput.type === "password";
  els.aiKeyInput.type = hidden ? "text" : "password";
  els.aiKeyRevealBtn.textContent = hidden ? "Sembunyikan" : "Lihat";
});

els.aiSaveKeyBtn?.addEventListener("click", handleSaveAiSettings);
els.aiTestKeyBtn?.addEventListener("click", handleTestAiConnection);
els.aiDeleteKeyBtn?.addEventListener("click", handleDeleteAiKey);

els.aiAnalyzeBtn?.addEventListener("click", () => runAiAnalysis(false));
els.aiReanalyzeBtn?.addEventListener("click", () => runAiAnalysis(true));

els.aiClearChatBtn?.addEventListener("click", () => {
  state.aiChatHistory = [];
  renderChatMessages();
});

els.aiQuickPrompts?.addEventListener("click", (e) => {
  const chip = e.target.closest("button[data-ai-prompt]");
  if (!chip) return;
  sendAiChatQuestion(chip.dataset.aiPrompt);
});

els.aiChatForm?.addEventListener("submit", (e) => {
  e.preventDefault();
  sendAiChatQuestion(els.aiChatInput?.value || "");
});

document.addEventListener("click", async (e) => {
  const copyBtn = e.target.closest('button[data-action="copy-ai-code"]');
  if (copyBtn) {
    const pre = document.getElementById(copyBtn.dataset.target);
    if (!pre) return;
    try {
      await navigator.clipboard.writeText(pre.textContent);
      const prev = copyBtn.textContent;
      copyBtn.textContent = "Tersalin!";
      setTimeout(() => {
        copyBtn.textContent = prev;
      }, 1400);
    } catch (_) {}
    return;
  }

  const triageBtn = e.target.closest('button[data-action="apply-ai-triage"]');
  if (triageBtn && state.currentJobId) {
    const findingId = triageBtn.dataset.findingId;
    const triage = triageBtn.dataset.triage;
    const reason = triageBtn.dataset.reason || "";
    try {
      triageBtn.disabled = true;
      const res = await api(
        `/api/scans/${encodeURIComponent(state.currentJobId)}/findings/${encodeURIComponent(findingId)}`,
        {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            triage_status: triage,
            triage_note: `[AI Gemini] ${reason}`.slice(0, 500),
          }),
        }
      );
      if (!res.ok) {
        triageBtn.disabled = false;
        alert("Gagal menerapkan rekomendasi triage AI.");
        return;
      }
      const updated = await res.json();
      const target = (state.lastFindings || []).find((f) => String(f.id) === String(findingId));
      if (target) {
        target.triage_status = updated.triage_status;
        target.triage_note = updated.triage_note;
      }
      if (typeof renderFilteredFindings === "function") renderFilteredFindings();
      triageBtn.textContent = `Triage Diterapkan: ${triageLabel(updated.triage_status)}`;
    } catch (_) {
      triageBtn.disabled = false;
      alert("Gagal terhubung ke server saat menerapkan triage.");
    }
  }
});
