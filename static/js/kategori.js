// Hasil per kategori (status tiap tes) dan peta OWASP Top 10.

// ---- Hasil per kategori (12 kategori, status tiap tes) ----
const STATUS_LABEL = { kritis: "Kritis", peringatan: "Peringatan", informasi: "Informasi", lulus: "Lulus", dilewati: "Dilewati" };

const STATUS_ORDER = ["kritis", "peringatan", "informasi", "lulus", "dilewati"];

function gradeClass(grade) {
  return String(grade || "none").replace("+", "p");
}

function renderCategories(cats) {
  const total = Object.fromEntries(STATUS_ORDER.map((s) => [s, 0]));
  cats.forEach((c) => STATUS_ORDER.forEach((s) => { total[s] += (c.jumlah || {})[s] || 0; }));
  const legend = STATUS_ORDER.filter((s) => total[s])
    .map((s) => `<span class="badge st-${s}">${total[s]} ${STATUS_LABEL[s]}</span>`).join("");

  const items = cats.map((c) => {
    const j = c.jumlah || {};
    const chips = STATUS_ORDER.filter((s) => j[s])
      .map((s) => `<span class="badge st-${s}">${j[s]} ${STATUS_LABEL[s]}</span>`).join("");
    const tests = (c.tes || []).map((t) => `
      <li class="cat-test">
        <span class="badge st-${escapeHtml(t.status)}">${escapeHtml(STATUS_LABEL[t.status] || t.status)}</span>
        <div>
          <div class="t-title">${escapeHtml(t.judul)}</div>
          <div class="t-evidence">${escapeHtml(t.bukti)}</div>
          ${t.saran ? `<div class="t-fix">Saran: ${escapeHtml(t.saran)}</div>` : ""}
        </div>
      </li>`).join("");
    const extra = (c.temuan_lain || []).map((f) => `
      <li class="cat-test">
        <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
        <div>
          <div class="t-title">${escapeHtml(f.detail)}</div>
          ${f.fix ? `<div class="t-fix">Saran: ${escapeHtml(f.fix)}</div>` : ""}
        </div>
      </li>`).join("");
    const open = j.kritis || j.peringatan ? " open" : "";
    const grade = c.nilai
      ? `<span class="cat-grade grade-${gradeClass(c.nilai)}" title="Skor ${c.skor}/100">${escapeHtml(c.nilai)}</span>`
      : `<span class="cat-grade grade-none" title="Semua tes pada kategori ini dilewati">-</span>`;
    return `
      <details class="cat"${open}>
        <summary><span class="cat-name">${escapeHtml(c.nama)}</span><span class="cat-chips">${chips}</span>${grade}</summary>
        <div class="cat-desc muted">${escapeHtml(c.deskripsi)}</div>
        <ul class="cat-tests">${tests}${extra}</ul>
      </details>`;
  }).join("");

  els.categoryBox.innerHTML = `<div class="cat-legend">${legend}</div>${items}`;
  els.categoryBox.classList.remove("hidden");
}

function renderOwasp(rows) {
  const items = rows.map((r) => `
      <li class="cat-test"><div>
        <div class="t-title">${escapeHtml(r.kode)} ${escapeHtml(r.nama)}: ${escapeHtml(r.status)}</div>
        ${r.temuan.map((t) => `<div class="t-evidence">${escapeHtml(t)}</div>`).join("")}
        <label class="t-fix"><input type="checkbox"> ${escapeHtml(r.manual)}</label>
      </div></li>`).join("");
  els.categoryBox.insertAdjacentHTML("beforeend",
    `<details class="cat"><summary><span class="cat-name">OWASP Top 10:2025</span></summary><ul class="cat-tests">${items}</ul></details>`);
}

async function loadCategories(data) {
  const done = ["completed", "timeout"].includes(data.status);
  if (!done) {
    els.categoryBox.classList.add("hidden");
    state.categoryJobId = null;
    return;
  }
  if (state.categoryJobId === data.id) return; // sudah tampil
  try {
    const res = await api(`/api/scans/${data.id}/categories`);
    if (!res.ok) return;
    const body = await res.json();
    if (!body.available || !body.categories.length) {
      els.categoryBox.classList.add("hidden");
      return;
    }
    state.categoryJobId = data.id;
    renderCategories(body.categories);
    renderOwasp(body.owasp || []);
  } catch (_) {
    els.categoryBox.classList.add("hidden");
  }
}
