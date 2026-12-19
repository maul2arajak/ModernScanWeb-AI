// Badge status, panel info/log, konfigurasi dari server, dan pilihan mode scan.

function setStatus(status) {
  const s = (status || "idle").toLowerCase();
  const labelMap = {
    idle: "SIAP",
    queued: "ANTREAN",
    running: "MEMINDAI",
    completed: "SELESAI",
    failed: "GAGAL",
    timeout: "WAKTU HABIS",
    cancelled: "DIHENTIKAN",
  };
  els.statusBadge.textContent = labelMap[s] || s.toUpperCase();
  els.statusBadge.className = `badge st-${s}`;
}

els.toggleInfoBtn.addEventListener("click", () => {
  const hidden = els.infoPanel.classList.toggle("hidden");
  els.toggleInfoBtn.textContent = hidden ? "Tampilkan Info" : "Sembunyikan Info";
});

if (els.toggleLogBtn) els.toggleLogBtn.addEventListener("click", () => {
  els.logPanel.classList.toggle("hidden");
});

if (els.closeLogBtn) els.closeLogBtn.addEventListener("click", () => {
  els.logPanel.classList.add("hidden");
});

async function loadConfig() {
  try {
    const res = await api("/api/config");
    if (!res.ok) return;
    const cfg = await res.json();
    state.safeAcademicMode = Boolean(cfg.safe_academic_mode);
    state.allowModeSwitch = Boolean(cfg.allow_mode_switch);
    applyModeUI();
  } catch (_) {}
}

function applyModeUI() {
  const switchHint = state.allowModeSwitch ? " (Klik Ganti)" : "";
  els.modePolicyBadge.style.cursor = state.allowModeSwitch ? "pointer" : "default";
  els.modePolicyBadge.title = state.allowModeSwitch
    ? "Klik untuk ganti Mode Aman / Mode Lab Penuh (hanya dari mesin server)"
    : "Mode ditentukan oleh SAFE_ACADEMIC_MODE di file .env";

  if (state.safeAcademicMode) {
    els.modePolicyBadge.textContent = `Mode Aman${switchHint}`;
    els.modeSelect.value = "fast";
    Array.from(els.modeSelect.options).forEach((opt) => {
      if (opt.value !== "fast") opt.disabled = true;
    });
    els.builtinOnly.checked = true;
    els.builtinOnly.disabled = true;
    if (els.policyNote) els.policyNote.textContent = "Mode Aman aktif: hanya memeriksa pengaturan dasar tanpa menyerang server target.";
  } else {
    els.modePolicyBadge.textContent = `Mode Lab Penuh${switchHint}`;
    Array.from(els.modeSelect.options).forEach((opt) => {
      opt.disabled = false;
    });
    els.builtinOnly.disabled = false;
    if (els.policyNote) els.policyNote.textContent = "Mode Lab Penuh aktif: semua mode bisa dipilih (pastikan hanya digunakan di lab/website dengan izin).";
  }
}

els.modePolicyBadge.addEventListener("click", async () => {
  if (!state.allowModeSwitch) return;
  try {
    const res = await api("/api/config/mode", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ safe_academic_mode: !state.safeAcademicMode }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Mode tidak dapat diganti.");
      return;
    }
    const cfg = await res.json();
    state.safeAcademicMode = Boolean(cfg.safe_academic_mode);
    applyModeUI();
  } catch (_) {}
});

// Otomatis lepas centang "Cek Bawaan Saja" jika memilih mode selain Cek Cepat
els.modeSelect.addEventListener("change", () => {
  if (els.modeSelect.value !== "fast") {
    els.builtinOnly.checked = false;
  }
});

// Pengalih tema Terang / Gelap agar nyaman dibaca di berbagai kondisi cahaya
function applyTheme(theme) {
  const mode = theme === "dark" ? "dark" : "light";
  document.documentElement.setAttribute("data-theme", mode);
  if (els.themeToggleBtn) {
    els.themeToggleBtn.textContent = mode === "dark" ? "Mode Terang" : "Mode Gelap";
  }
  try {
    localStorage.setItem("msw_theme", mode);
  } catch (_) {}
}

(function initTheme() {
  let saved = "light";
  try {
    saved = localStorage.getItem("msw_theme") || "light";
  } catch (_) {}
  applyTheme(saved);
})();

if (els.themeToggleBtn) {
  els.themeToggleBtn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme");
    applyTheme(current === "dark" ? "light" : "dark");
  });
}
