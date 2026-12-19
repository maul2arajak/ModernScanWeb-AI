// Tombol unduh laporan (HTML, JSON, CSV, SARIF, log teks).

els.downloadHtmlBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/report/html`, `modernscanweb-laporan-${state.currentJobId.slice(0, 8)}.html`);
});

els.downloadJsonBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/report/json`, `modernscanweb-laporan-${state.currentJobId.slice(0, 8)}.json`);
});

els.downloadCsvBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/export.csv`, `modernscanweb-temuan-${state.currentJobId.slice(0, 8)}.csv`);
});

els.downloadSarifBtn.addEventListener("click", () => {
  if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/export.sarif`, `modernscanweb-${state.currentJobId.slice(0, 8)}.sarif`);
});

if (els.downloadSiemBtn) {
  els.downloadSiemBtn.addEventListener("click", () => {
    if (state.currentJobId) downloadFile(`/api/scans/${state.currentJobId}/export.siem`, `modernscanweb-siem-${state.currentJobId.slice(0, 8)}.ndjson`);
  });
}

els.downloadTxtBtn.addEventListener("click", () => {
  const blob = new Blob([state.lastRawOutput], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `modernscanweb-log-${(state.currentJobId || "hasil").slice(0, 8)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
});
