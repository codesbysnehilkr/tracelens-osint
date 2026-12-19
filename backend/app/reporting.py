from __future__ import annotations

import csv
import html
import io
import json

from .models import ScanRecord


def _safe_csv_cell(value: object) -> str:
    text = str(value if value is not None else "")
    # Neutralize CSV formula injection (Excel/Sheets) while keeping E.164 phone numbers readable
    if text.startswith(("=", "@", "\t", "\r")):
        return "'" + text
    if text.startswith(("+", "-")) and not all(c.isdigit() or c in "+- ()" for c in text):
        return "'" + text
    return text


def export_json(scan: ScanRecord) -> str:
    return json.dumps(scan.model_dump(mode="json"), indent=2, ensure_ascii=False)


def export_csv(scan: ScanRecord) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "Scan ID",
            "Target",
            "Type",
            "Module",
            "Category",
            "Status",
            "Confidence",
            "Severity",
            "Title",
            "Summary",
            "Data Classes",
            "Source URL",
            "Timestamp",
        ]
    )
    for f in scan.findings:
        writer.writerow(
            [
                _safe_csv_cell(scan.id),
                _safe_csv_cell(scan.target_normalized),
                _safe_csv_cell(scan.target_type.value),
                _safe_csv_cell(f.module_name),
                _safe_csv_cell(f.category.value),
                _safe_csv_cell(f.status.value),
                _safe_csv_cell(f.confidence.value),
                _safe_csv_cell(f.severity),
                _safe_csv_cell(f.title),
                _safe_csv_cell(f.summary),
                _safe_csv_cell(", ".join(f.data_classes)),
                _safe_csv_cell(f.source_url or ""),
                _safe_csv_cell(f.timestamp),
            ]
        )
    return buffer.getvalue()


def export_html_report(scan: ScanRecord) -> str:
    esc = html.escape
    risk_colors = {
        "Critical": "#be123c",
        "High": "#c2410c",
        "Moderate": "#b45309",
        "Low": "#047857",
        "Minimal": "#0369a1",
    }
    risk_color = risk_colors.get(scan.risk_level, "#0f172a")

    breakdown_rows = "".join(
        f"""
        <tr>
            <td><strong>{esc(item.label)}</strong></td>
            <td style="text-align:right;font-family:monospace">+{item.points}</td>
            <td>{esc(item.reason)}</td>
        </tr>
        """
        for item in scan.score_breakdown
    ) or '<tr><td colspan="3" style="color:#64748b">No risk points triggered by completed modules.</td></tr>'

    module_rows = "".join(
        f"""
        <tr>
            <td><strong>{esc(m.module_name)}</strong></td>
            <td>{esc(m.auth_tier.value.replace("_", " ").title())}</td>
            <td><span class="pill status-{esc(m.status.value)}">{esc(m.status.value.replace("_", " ").upper())}</span></td>
            <td style="font-family:monospace">{m.duration_ms} ms{" (cached)" if m.cached else ""}</td>
            <td>{esc(m.summary)}</td>
        </tr>
        """
        for m in scan.module_results
    )

    finding_rows = "".join(
        f"""
        <tr>
            <td>{esc(f.module_name)}</td>
            <td>{esc(f.category.value.upper())}</td>
            <td><span class="pill sev-{esc(f.severity)}">{esc(f.severity.upper())}</span></td>
            <td>{esc(f.confidence.value.upper())}</td>
            <td>
                <strong>{esc(f.title)}</strong><br/>
                <span style="color:#475569;font-size:12px">{esc(f.summary)}</span>
                {"<br/><span style='font-size:11px;color:#0f766e'>Data classes: " + esc(", ".join(f.data_classes)) + "</span>" if f.data_classes else ""}
            </td>
        </tr>
        """
        for f in scan.findings
        if f.status.value != "skipped"
    ) or '<tr><td colspan="5" style="color:#64748b">No findings recorded.</td></tr>'

    rem_items = "".join(
        f"""
        <li class="rem-item">
            <span class="pill sev-{esc(r.priority)}">{esc(r.priority.upper())}</span>
            <strong>{esc(r.title)}</strong>
            <p>{esc(r.detail)}</p>
        </li>
        """
        for r in scan.remediations
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>TraceLens OSINT Report — {esc(scan.target_normalized)}</title>
<style>
  :root {{ --ink:#0f172a; --muted:#475569; --border:#e2e8f0; --bg:#f8fafc; }}
  * {{ box-sizing:border-box; }}
  body {{ font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; margin:0; padding:32px; color:var(--ink); background:#fff; line-height:1.45; }}
  .wrap {{ max-width:980px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:flex-start; gap:24px; border-bottom:2px solid var(--ink); padding-bottom:18px; margin-bottom:24px; }}
  h1 {{ margin:0 0 6px; font-size:24px; letter-spacing:-0.02em; }}
  h2 {{ margin:28px 0 12px; font-size:15px; text-transform:uppercase; letter-spacing:0.06em; color:#334155; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  .meta {{ color:var(--muted); font-size:13px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .score-box {{ text-align:right; min-width:160px; padding:12px 16px; border:1px solid var(--border); border-radius:10px; background:var(--bg); }}
  .score-num {{ font-size:34px; font-weight:800; color:{risk_color}; line-height:1; }}
  .score-lbl {{ font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.08em; color:{risk_color}; margin-top:4px; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:18px; }}
  .kpi {{ padding:12px 14px; border:1px solid var(--border); border-radius:8px; background:var(--bg); }}
  .kpi span {{ display:block; font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }}
  .kpi strong {{ font-size:22px; font-family:ui-monospace,monospace; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid var(--border); padding:9px 8px; text-align:left; vertical-align:top; }}
  th {{ font-size:11px; text-transform:uppercase; letter-spacing:0.05em; color:var(--muted); background:var(--bg); }}
  .pill {{ display:inline-block; padding:2px 7px; border-radius:999px; font-size:10px; font-weight:700; letter-spacing:0.04em; background:#e2e8f0; color:#334155; }}
  .sev-critical, .status-error {{ background:#ffe4e6; color:#9f1239; }}
  .sev-high, .status-found {{ background:#ffedd5; color:#9a3412; }}
  .sev-medium, .status-rate_limited {{ background:#fef3c7; color:#92400e; }}
  .sev-low, .status-not_found {{ background:#d1fae5; color:#065f46; }}
  .sev-info, .status-info {{ background:#e0f2fe; color:#075985; }}
  .rem-list {{ list-style:none; padding:0; margin:0; display:grid; gap:10px; }}
  .rem-item {{ padding:12px 14px; border:1px solid var(--border); border-radius:8px; background:var(--bg); }}
  .rem-item p {{ margin:6px 0 0; font-size:13px; color:var(--muted); }}
  .disclaimer {{ margin-top:28px; padding:12px 14px; border-left:3px solid #0284c7; background:#f0f9ff; font-size:12px; color:#334155; }}
  .print-btn {{ margin-top:10px; padding:7px 14px; border:none; border-radius:6px; background:#0f172a; color:#fff; cursor:pointer; font-size:12px; font-weight:600; }}
  @media print {{
    body {{ padding:0; }}
    .print-btn {{ display:none; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>TraceLens OSINT Assessment Report</h1>
      <div class="meta">Target: <strong>{esc(scan.target_normalized)}</strong> ({esc(scan.target_type.value.upper())})</div>
      <div class="meta">Scan ID: {esc(scan.id)} · Completed: {esc(scan.completed_at or scan.created_at)} · Duration: {scan.duration_ms} ms</div>
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
    <div class="score-box">
      <div class="score-num">{scan.exposure_score}<span style="font-size:16px;color:#64748b">/100</span></div>
      <div class="score-lbl">{esc(scan.risk_level)} Exposure</div>
    </div>
  </header>

  <div class="kpis">
    <div class="kpi"><span>Unique Breaches</span><strong>{scan.breach_count}</strong></div>
    <div class="kpi"><span>Infostealer Hits</span><strong>{scan.infostealer_count}</strong></div>
    <div class="kpi"><span>Linked Accounts / IDs</span><strong>{scan.account_count}</strong></div>
    <div class="kpi"><span>Collectors Run</span><strong>{scan.modules_completed}/{scan.modules_total}</strong></div>
  </div>

  <h2>Exposure Score Breakdown</h2>
  <table>
    <thead><tr><th>Factor</th><th style="text-align:right">Points</th><th>Rationale</th></tr></thead>
    <tbody>{breakdown_rows}</tbody>
  </table>

  <h2>Collector Execution Matrix</h2>
  <table>
    <thead><tr><th>Module</th><th>Tier</th><th>Status</th><th>Latency</th><th>Summary</th></tr></thead>
    <tbody>{module_rows}</tbody>
  </table>

  <h2>Detailed Findings</h2>
  <table>
    <thead><tr><th>Module</th><th>Category</th><th>Severity</th><th>Confidence</th><th>Finding</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>

  <h2>Recommended Remediation</h2>
  <ul class="rem-list">{rem_items}</ul>

  <div class="disclaimer">
    <strong>Methodology & Disclaimer:</strong> {esc(scan.disclaimer)}
  </div>
</div>
</body>
</html>"""
