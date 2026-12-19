// Fungsi kecil serbaguna: escape HTML, fetch, unduh berkas, format tanggal.

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

async function api(path, opts = {}) {
  return fetch(path, opts);
}

async function downloadFile(url, filename) {
  try {
    const res = await api(url);
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      alert(err.detail || "Gagal mengunduh file.");
      return;
    }
    const href = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = href;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(href);
  } catch (err) {
    alert(`Gagal terhubung ke server: ${err.message}`);
  }
}

function parseServerDate(value) {
  if (!value) return null;
  const str = String(value);
  // Server mengirim UTC. Jika zona waktu hilang, anggap UTC.
  const hasZone = /(Z|[+-]\d{2}:?\d{2})$/.test(str);
  const d = new Date(hasZone ? str : `${str}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

function formatDate(value) {
  const d = parseServerDate(value);
  return d ? d.toLocaleString("id-ID", { dateStyle: "medium", timeStyle: "short" }) : "-";
}
