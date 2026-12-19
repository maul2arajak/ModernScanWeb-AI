// Ringkasan skor, cakupan pemeriksaan, dan perbandingan dengan scan sebelumnya.

// ---------- Ringkasan skor & perbandingan scan ----------

function renderSummary(data) {
  if (data.status !== "completed" || data.score == null) {
    els.summaryBox.classList.add("hidden");
    state.summaryJobId = null;
    return;
  }
  if (state.summaryJobId === data.id) return; // sudah tampil, jangan timpa hasil perbandingan
  state.summaryJobId = data.id;
  els.summaryBox.innerHTML = `
    <div class="grade-box grade-${gradeClass(data.grade)}">
      <div class="grade-letter">${escapeHtml(data.grade)}</div>
      <div class="grade-score">Skor ${data.score}/100</div>
    </div>
    <div id="compareBox" class="compare-box muted">Membandingkan dengan scan sebelumnya...</div>`;
  els.summaryBox.classList.remove("hidden");
  loadCompare(data.id);
}

function renderCoverage(data) {
  document.getElementById("coverageBox")?.remove();
  const gaps = data.incomplete_modules || [];
  let title = "";
  if (data.status === "timeout") title = "Waktu habis. Hasil di bawah hanya sebagian.";
  else if (data.status === "completed" && gaps.length) title = "Pemeriksaan TIDAK LENGKAP. Skor hanya berdasarkan bagian yang berjalan:";
  if (!title) return;
  const box = document.createElement("div");
  box.id = "coverageBox";
  box.className = "compare-box";
  box.innerHTML = `<strong>${escapeHtml(title)}</strong><ul>${gaps.map((g) => `<li>${escapeHtml(g)}</li>`).join("")}</ul>`;
  els.summaryBox.after(box);
}

function findingList(items) {
  return `<ul>${items
    .slice(0, 5)
    .map((f) => `<li><span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span> ${escapeHtml(f.module)}: ${escapeHtml(f.detail)}</li>`)
    .join("")}${items.length > 5 ? `<li class="muted">dan ${items.length - 5} lainnya</li>` : ""}</ul>`;
}

async function loadCompare(jobId) {
  try {
    const res = await api(`/api/scans/${encodeURIComponent(jobId)}/compare`);
    const box = document.getElementById("compareBox");
    if (!res.ok || !box || state.summaryJobId !== jobId) return;
    const c = await res.json();
    if (!c.has_previous) {
      box.textContent = "Ini scan pertama untuk target ini. Scan lagi setelah perbaikan untuk melihat perkembangannya.";
      return;
    }
    const d = c.score_delta;
    const deltaText = d === 0 ? "skor tetap" : `skor ${d > 0 ? "naik" : "turun"} ${Math.abs(d)} poin`;
    const deltaClass = d > 0 ? "delta-up" : d < 0 ? "delta-down" : "";
    box.innerHTML = `
      <div>Dibanding scan ${escapeHtml(formatDate(c.previous_date))}:
        <strong>${c.new.length}</strong> temuan baru,
        <strong>${c.fixed.length}</strong> sudah diperbaiki,
        <strong>${c.unchanged}</strong> masih sama,
        <span class="${deltaClass}">${deltaText}</span>.</div>
      ${c.new.length ? `<div style="margin-top:8px;">Baru:${findingList(c.new)}</div>` : ""}
      ${c.fixed.length ? `<div style="margin-top:8px;">Sudah diperbaiki:${findingList(c.fixed)}</div>` : ""}`;
  } catch (_) {}
}
