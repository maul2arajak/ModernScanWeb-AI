"""Gaya (CSS) laporan HTML mode gelap (dark mode) yang nyaman dibaca & siap cetak PDF."""

CSS = """  * { box-sizing: border-box; }
  :root { color-scheme: dark; }
  body {
    font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
    background: #0f172a;
    color: #f8fafc;
    margin: 0 auto;
    max-width: 1080px;
    padding: 28px 24px 48px;
    font-size: 15px;
    line-height: 1.6;
  }
  h1 { color: #2dd4bf; margin: 0 0 6px; font-size: 26px; letter-spacing: -0.01em; }
  h2 { color: #f8fafc; margin: 28px 0 12px; font-size: 18px; border-bottom: 2px solid #334155; padding-bottom: 6px; }
  h4 { margin: 12px 0 4px; color: #5eead4; font-size: 15px; }
  .meta { color: #94a3b8; margin-bottom: 22px; font-size: 14px; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .stat-box { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 14px 16px; box-shadow: 0 2px 6px rgba(0, 0, 0, 0.28); }
  .stat-num { font-size: 26px; font-weight: 800; color: #2dd4bf; line-height: 1.2; }
  table { width: 100%; border-collapse: collapse; background: #1e293b; border: 1px solid #334155; border-radius: 8px; overflow: hidden; margin-bottom: 24px; }
  th, td { padding: 12px 14px; border-bottom: 1px solid #334155; text-align: left; font-size: 14px; vertical-align: top; overflow-wrap: anywhere; color: #e2e8f0; }
  th { background: #162033; color: #cbd5e1; font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.03em; }
  tbody tr:hover { background: #26354c; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 6px; font-weight: 700; font-size: 11.5px; text-transform: uppercase; border: 1px solid transparent; }
  .badge.info { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; border-color: #64748b; }
  .badge.low { background: rgba(45, 212, 191, 0.18); color: #5eead4; border-color: #2dd4bf; }
  .badge.medium { background: rgba(234, 179, 8, 0.18); color: #fde047; border-color: #facc15; }
  .badge.high { background: rgba(249, 115, 22, 0.18); color: #fdba74; border-color: #fb923c; }
  .badge.critical { background: rgba(239, 68, 68, 0.2); color: #fca5a5; border-color: #f87171; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; margin-bottom: 14px; overflow: hidden; }
  details.card summary { cursor: pointer; }
  .card-head { display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; background: #162033; font-weight: 700; color: #f8fafc; border-bottom: 1px solid #334155; }
  .pill { padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; margin-left: 6px; }
  .pill.ok { background: rgba(34, 197, 94, 0.18); color: #86efac; }
  .pill.skip { background: rgba(234, 179, 8, 0.18); color: #fde047; }
  .pill.err { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
  .muted { color: #94a3b8; font-size: 13px; margin-top: 3px; }
  .pad { padding: 8px 16px 12px; }
  .ringkas { display: flex; align-items: center; gap: 20px; margin-bottom: 20px; background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 16px 20px; }
  .grade { width: 84px; height: 84px; border-radius: 12px; display: grid; place-items: center; font-size: 36px; font-weight: 800; color: #ffffff; }
  .skor { font-size: 34px; font-weight: 800; color: #f8fafc; }
  .skor small { font-size: 15px; color: #94a3b8; margin-left: 2px; font-weight: 600; }
  .g-a { background: #15803d; } .g-b { background: #0f766e; } .g-c { background: #ca8a04; } .g-d { background: #ea580c; } .g-f { background: #dc2626; } .g-- { background: #475569; }
  details.kat { background: #1e293b; border: 1px solid #334155; border-radius: 10px; margin-bottom: 10px; overflow: hidden; }
  details.kat summary { display: flex; align-items: center; gap: 12px; padding: 12px 16px; cursor: pointer; background: #162033; }
  .kat-nama { font-weight: 700; flex: 1; color: #f8fafc; }
  .kat-chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .kat-nilai { min-width: 40px; text-align: center; padding: 4px 8px; border-radius: 6px; font-weight: 800; color: #ffffff; }
  .tes-list { list-style: none; margin: 0; padding: 0 16px 12px; }
  .tes { display: flex; gap: 12px; padding: 10px 0; border-top: 1px solid #334155; font-size: 14px; color: #e2e8f0; }
  .chip { display: inline-block; align-self: flex-start; min-width: 82px; text-align: center; white-space: nowrap; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 700; }
  .chip.kritis { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
  .chip.peringatan { background: rgba(234, 179, 8, 0.18); color: #fde047; }
  .chip.informasi { background: rgba(148, 163, 184, 0.16); color: #cbd5e1; }
  .chip.lulus { background: rgba(34, 197, 94, 0.18); color: #86efac; }
  .chip.dilewati { background: rgba(100, 116, 139, 0.22); color: #94a3b8; }
  .saran { color: #5eead4; background: rgba(45, 212, 191, 0.12); border: 1px solid rgba(45, 212, 191, 0.3); padding: 6px 10px; border-radius: 6px; margin-top: 6px; font-size: 13.5px; }
  pre { margin: 0; padding: 14px 16px; white-space: pre-wrap; word-break: break-word; font-size: 12.5px; background: #090f1d; color: #e2e8f0; border-top: 1px solid #1e293b; border-radius: 0 0 8px 8px; }
  details.card pre { border: 1px solid #334155; border-radius: 8px; margin-bottom: 10px; }
  @media print {
    body { background: #0f172a; color: #f8fafc; padding: 0; max-width: none; font-size: 12pt; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    .stat-box, .card, details.kat, .ringkas, table { box-shadow: none; break-inside: avoid; }
  }
"""
