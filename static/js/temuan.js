// Daftar temuan, filter, status triage analis, dan panduan solusinya.

const TRIAGE_OPTIONS = [
  { value: "open", label: "Open" },
  { value: "in_progress", label: "In Progress" },
  { value: "fixed", label: "Fixed" },
  { value: "false_positive", label: "False Positive" },
  { value: "accepted_risk", label: "Accepted Risk" },
];

function matchGuideKey(detail) {
  for (const item of REMEDIATION_KB) {
    if (item.match.test(detail)) return item.key;
  }
  return null;
}

function buildTriageSelect(finding) {
  if (!finding.id || !state.currentJobId) {
    return '<span class="muted">-</span>';
  }
  const current = finding.triage_status || "open";
  const opts = TRIAGE_OPTIONS.map(
    (o) => `<option value="${o.value}"${o.value === current ? " selected" : ""}>${o.label}</option>`
  ).join("");
  return `<select class="triage-select triage-${escapeHtml(current)}" data-finding-id="${finding.id}" aria-label="Status triage temuan">${opts}</select>`;
}

function renderFilteredFindings() {
  const all = state.lastFindings || [];
  if (all.length === 0) {
    els.findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">Tidak ditemukan celah pada pemeriksaan ini.</td></tr>';
    return;
  }

  const query = (els.findingSearchInput?.value || "").trim().toLowerCase();
  const sev = els.severityFilter?.value || "";
  const triage = els.triageFilter?.value || "";

  const filtered = all.filter((f) => {
    if (sev && f.severity !== sev) return false;
    const status = f.triage_status || "open";
    if (triage && status !== triage) return false;
    if (query) {
      const hay = `${f.module} ${f.detail} ${f.recommendation || ""}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    els.findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">Tidak ada temuan yang cocok dengan filter saat ini.</td></tr>';
    return;
  }

  els.findingsBody.innerHTML = filtered
    .map((f) => {
      const key = matchGuideKey(`${f.module} ${f.detail}`);
      const btn = key
        ? `<button class="btn btn-sm" type="button" data-action="solution" data-key="${escapeHtml(key)}">Solusi</button>`
        : '<span class="muted">-</span>';
      return `
        <tr>
          <td><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
          <td>${escapeHtml(f.module)}</td>
          <td>
            <div>${escapeHtml(f.detail)}</div>
            ${f.recommendation ? `<div class="muted" style="margin-top:4px;">Saran: ${escapeHtml(f.recommendation)}</div>` : ""}
          </td>
          <td>${buildTriageSelect(f)}</td>
          <td>${btn}</td>
        </tr>`;
    })
    .join("");
}

function renderFindingsAndSolutions(findings) {
  state.lastFindings = findings || [];
  if (state.lastFindings.length === 0) {
    els.findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">Tidak ditemukan celah pada pemeriksaan ini.</td></tr>';
    els.solutionsContainer.innerHTML = '<p class="empty-note">Tidak ada temuan yang perlu diperbaiki.</p>';
    return;
  }

  const matchedKeys = new Set();
  state.lastFindings.forEach((f) => {
    const key = matchGuideKey(`${f.module} ${f.detail}`);
    if (key) matchedKeys.add(key);
  });

  renderFilteredFindings();

  const guides = REMEDIATION_KB.filter((g) => matchedKeys.has(g.key));
  if (guides.length === 0) {
    els.solutionsContainer.innerHTML = '<p class="empty-note">Ikuti saran perbaikan pada tiap baris temuan di tabel atas.</p>';
    return;
  }

  els.solutionsContainer.innerHTML = guides
    .map(
      (g) => `
      <div id="sol-${escapeHtml(g.key)}" class="solution-card">
        <div class="solution-head">
          <strong>${escapeHtml(g.title)}</strong>
          <button class="btn btn-sm" type="button" data-action="copy" data-key="${escapeHtml(g.key)}">Salin Kode</button>
        </div>
        <div class="muted">${escapeHtml(g.risk)}</div>
        <pre id="code-${escapeHtml(g.key)}" class="code">${escapeHtml(g.snippet)}</pre>
      </div>`
    )
    .join("");
}

function focusSolution(key) {
  document.querySelectorAll(".solution-card").forEach((c) => c.classList.remove("highlight"));
  const el = document.getElementById(`sol-${key}`);
  if (el) {
    el.classList.add("highlight");
    el.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

async function copySnippet(key) {
  const pre = document.getElementById(`code-${key}`);
  if (!pre) return;
  try {
    await navigator.clipboard.writeText(pre.textContent);
    alert("Kode konfigurasi berhasil disalin.");
  } catch (_) {}
}

async function updateFindingTriage(findingId, status, selectEl) {
  if (!state.currentJobId) return;
  try {
    selectEl.disabled = true;
    const res = await api(`/api/scans/${encodeURIComponent(state.currentJobId)}/findings/${findingId}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ triage_status: status }),
    });
    if (!res.ok) {
      alert("Gagal menyimpan status triage.");
      return;
    }
    const updated = await res.json();
    const target = state.lastFindings.find((f) => String(f.id) === String(findingId));
    if (target) target.triage_status = updated.triage_status;
    selectEl.className = `triage-select triage-${updated.triage_status}`;
    if (typeof refreshAiTriageButtons === "function") refreshAiTriageButtons();
  } catch (_) {
    alert("Gagal terhubung ke server saat menyimpan status triage.");
  } finally {
    selectEl.disabled = false;
  }
}

if (els.findingSearchInput) els.findingSearchInput.addEventListener("input", renderFilteredFindings);
if (els.severityFilter) els.severityFilter.addEventListener("change", renderFilteredFindings);
if (els.triageFilter) els.triageFilter.addEventListener("change", renderFilteredFindings);

document.addEventListener("change", (e) => {
  const sel = e.target.closest("select.triage-select[data-finding-id]");
  if (!sel) return;
  updateFindingTriage(sel.dataset.findingId, sel.value, sel);
});
