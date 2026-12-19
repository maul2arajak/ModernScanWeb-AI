"""Gaya (CSS) laporan HTML eksekutif & siap cetak PDF. Dipisah dari format_html.py agar bersih."""

CSS = """  * { box-sizing: border-box; }
  body {
    font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
    background: #f3f6fa;
    color: #0f172a;
    margin: 0 auto;
    max-width: 1080px;
    padding: 28px 24px 48px;
    font-size: 15px;
    line-height: 1.6;
  }
  h1 { color: #0f766e; margin: 0 0 6px; font-size: 26px; letter-spacing: -0.01em; }
  h2 { color: #0f172a; margin: 28px 0 12px; font-size: 18px; border-bottom: 2px solid #d5dee8; padding-bottom: 6px; }
  h4 { margin: 12px 0 4px; color: #0f766e; font-size: 15px; }
  .meta { color: #475569; margin-bottom: 22px; font-size: 14px; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .stat-box { background: #ffffff; border: 1px solid #d5dee8; border-radius: 10px; padding: 14px 16px; box-shadow: 0 1px 2px rgba(15, 23, 42, 0.05); }
  .stat-num { font-size: 26px; font-weight: 800; color: #0f766e; line-height: 1.2; }
  table { width: 100%; border-collapse: collapse; background: #ffffff; border: 1px solid #d5dee8; border-radius: 8px; overflow: hidden; margin-bottom: 24px; }
  th, td { padding: 12px 14px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 14px; vertical-align: top; overflow-wrap: anywhere; }
  th { background: #f8fafc; color: #334155; font-size: 12.5px; text-transform: uppercase; letter-spacing: 0.03em; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 6px; font-weight: 700; font-size: 11.5px; text-transform: uppercase; border: 1px solid transparent; }
  .badge.info { background: #e2e8f0; color: #334155; border-color: #cbd5e1; }
  .badge.low { background: #ccfbf1; color: #0f766e; border-color: #5eead4; }
  .badge.medium { background: #fef3c7; color: #92400e; border-color: #fcd34d; }
  .badge.high { background: #ffedd5; color: #c2410c; border-color: #fdba74; }
  .badge.critical { background: #fee2e2; color: #b91c1c; border-color: #fca5a5; }
  .card { background: #ffffff; border: 1px solid #d5dee8; border-radius: 10px; margin-bottom: 14px; overflow: hidden; }
  details.card summary { cursor: pointer; }
  .card-head { display: flex; justify-content: space-between; align-items: center; padding: 12px 16px; background: #f8fafc; font-weight: 700; color: #0f172a; }
  .pill { padding: 2px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; margin-left: 6px; }
  .pill.ok { background: #dcfce7; color: #15803d; }
  .pill.skip { background: #fef3c7; color: #92400e; }
  .pill.err { background: #fee2e2; color: #b91c1c; }
  .muted { color: #475569; font-size: 13px; margin-top: 3px; }
  .pad { padding: 4px 16px 12px; }
  .ringkas { display: flex; align-items: center; gap: 20px; margin-bottom: 20px; background: #ffffff; border: 1px solid #d5dee8; border-radius: 10px; padding: 16px 20px; }
  .grade { width: 84px; height: 84px; border-radius: 12px; display: grid; place-items: center; font-size: 36px; font-weight: 800; color: #ffffff; }
  .skor { font-size: 34px; font-weight: 800; color: #0f172a; }
  .skor small { font-size: 15px; color: #475569; margin-left: 2px; font-weight: 600; }
  .g-a { background: #15803d; } .g-b { background: #0f766e; } .g-c { background: #ca8a04; } .g-d { background: #ea580c; } .g-f { background: #dc2626; } .g-- { background: #64748b; }
  details.kat { background: #ffffff; border: 1px solid #d5dee8; border-radius: 10px; margin-bottom: 10px; overflow: hidden; }
  details.kat summary { display: flex; align-items: center; gap: 12px; padding: 12px 16px; cursor: pointer; background: #f8fafc; }
  .kat-nama { font-weight: 700; flex: 1; color: #0f172a; }
  .kat-chips { display: flex; gap: 6px; flex-wrap: wrap; }
  .kat-nilai { min-width: 40px; text-align: center; padding: 4px 8px; border-radius: 6px; font-weight: 800; color: #ffffff; }
  .tes-list { list-style: none; margin: 0; padding: 0 16px 12px; }
  .tes { display: flex; gap: 12px; padding: 10px 0; border-top: 1px solid #e2e8f0; font-size: 14px; }
  .chip { display: inline-block; align-self: flex-start; min-width: 82px; text-align: center; white-space: nowrap; padding: 2px 8px; border-radius: 999px; font-size: 11.5px; font-weight: 700; }
  .chip.kritis { background: #fee2e2; color: #b91c1c; }
  .chip.peringatan { background: #fef3c7; color: #92400e; }
  .chip.informasi { background: #e2e8f0; color: #334155; }
  .chip.lulus { background: #dcfce7; color: #15803d; }
  .chip.dilewati { background: #f1f5f9; color: #64748b; }
  .saran { color: #0b5c56; background: #e6f7f5; padding: 6px 10px; border-radius: 6px; margin-top: 6px; font-size: 13.5px; }
  pre { margin: 0; padding: 14px 16px; white-space: pre-wrap; word-break: break-word; font-size: 12.5px; background: #0f172a; color: #f1f5f9; border-radius: 0 0 8px 8px; }
  @media print {
    body { background: #ffffff; padding: 0; max-width: none; font-size: 12pt; }
    .stat-box, .card, details.kat, .ringkas, table { box-shadow: none; break-inside: avoid; }
    pre { background: #f8fafc; color: #0f172a; border: 1px solid #cbd5e1; }
  }
"""
