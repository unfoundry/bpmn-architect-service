#!/usr/bin/env python3
"""
==============================================================================
BPMN Architect - Standalone A3 Landscape Vector PDF Exporter
==============================================================================
On-demand CLI script that fetches diagram metadata and pre-rendered vector SVG
from the BPMN Architect Service API and produces a print-ready A3 Landscape PDF
with a branded header and permanent BPMN Architect + bpmn.io footer.

Dependencies (kept outside the core microservice):
    pip install weasyprint

Usage:
    python scripts/export_pdf.py --id A2nX5VOZAp1W@1.2 --out process.pdf
    python scripts/export_pdf.py --id A2nX5VOZAp1W --url http://127.0.0.1:8002 --master-key dev-master-key-12345
==============================================================================
"""

import argparse
import html
import json
import sys
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def _http_get(url: str, headers: dict) -> bytes:
    req = urllib.request.Request(url, headers=headers, method="GET")
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.read()


def build_a3_html(meta: dict, svg_markup: str, logo_svg: str, ref: str) -> str:
    title = html.escape(meta.get("friendly_name") or ref)
    category = html.escape(meta.get("project_name") or "Uncategorized")
    folder = html.escape(meta.get("folder_path") or "/")
    author = html.escape(meta.get("author") or "unknown")
    version = meta.get("active_version") or meta.get("latest_version")
    ver_label = f"v{html.escape(version)}" if version else "Draft"
    exported_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <style>
    @page {{
      size: A3 landscape;
      margin: 12mm 14mm 16mm 14mm;
      @bottom-left {{
        content: "Powered by BPMN Architect";
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 8.5pt;
        color: #64748b;
      }}
      @bottom-right {{
        content: "Diagram Engine: bpmn.io  |  Exported {exported_at}";
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 8.5pt;
        color: #64748b;
      }}
    }}
    body {{
      margin: 0;
      padding: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #1e293b;
    }}
    .pdf-header {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 1.5px solid #cbd5e1;
      padding-bottom: 6mm;
      margin-bottom: 6mm;
    }}
    .pdf-title {{
      font-size: 18pt;
      font-weight: 700;
      margin: 0 0 2mm 0;
      color: #0f172a;
    }}
    .pdf-meta {{
      font-size: 9pt;
      color: #475569;
    }}
    .badge {{
      display: inline-block;
      background: #e8f4fc;
      color: #005eb8;
      border: 1px solid #bae6fd;
      border-radius: 4px;
      padding: 1px 6px;
      font-weight: 700;
      margin-right: 6px;
    }}
    .pdf-logo svg {{
      height: 11mm;
      width: auto;
    }}
    .diagram-stage {{
      width: 100%;
      height: 235mm;
      display: flex;
      align-items: center;
      justify-content: center;
      border: 1px solid #e2e8f0;
      border-radius: 4px;
      background: #ffffff;
      padding: 4mm;
      box-sizing: border-box;
    }}
    .diagram-stage svg {{
      max-width: 100%;
      max-height: 100%;
      width: auto;
      height: auto;
    }}
  </style>
</head>
<body>
  <header class="pdf-header">
    <div>
      <h1 class="pdf-title">{title}</h1>
      <div class="pdf-meta">
        <span class="badge">{ver_label}</span>
        Category: <strong>{category}</strong> &nbsp;&bull;&nbsp;
        Folder: <strong>{folder}</strong> &nbsp;&bull;&nbsp;
        Author: <strong>{author}</strong>
      </div>
    </div>
    <div class="pdf-logo">{logo_svg}</div>
  </header>
  <main class="diagram-stage">
    {svg_markup}
  </main>
</body>
</html>"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Export a BPMN Architect diagram to A3 Landscape vector PDF.")
    parser.add_argument("--id", required=True, help="Diagram ID or ID@version (e.g. A2nX5VOZAp1W@1.2)")
    parser.add_argument("--url", default="http://127.0.0.1:8002", help="Base URL of bpmn-architect-service")
    parser.add_argument("--out", default="", help="Output PDF file path (defaults to <id>.pdf)")
    parser.add_argument("--master-key", default="", help="Optional X-Master-Key header")
    parser.add_argument("--iis-user", default="", help="Optional X-Forwarded-User header")
    parser.add_argument("--logo", default="", help="Optional path to custom SVG logo")
    args = parser.parse_args()

    try:
        from weasyprint import HTML  # type: ignore
    except ImportError:
        print("Error: 'weasyprint' is required for vector PDF export. Install with: pip install weasyprint", file=sys.stderr)
        return 1

    base_url = args.url.rstrip("/")
    headers = {}
    if args.master_key:
        headers["X-Master-Key"] = args.master_key
    if args.iis_user:
        headers["X-Forwarded-User"] = args.iis_user

    encoded_ref = urllib.parse.quote(args.id, safe="@")
    meta = json.loads(_http_get(f"{base_url}/api/diagram/{encoded_ref}", headers).decode("utf-8"))
    svg_markup = _http_get(f"{base_url}/api/diagram/{encoded_ref}/svg", headers).decode("utf-8")

    logo_svg = ""
    if args.logo and Path(args.logo).exists():
        logo_svg = Path(args.logo).read_text(encoding="utf-8")
    else:
        local_logo = Path(__file__).resolve().parent.parent / "static" / "img" / "bpmn-architect.svg"
        if local_logo.exists():
            logo_svg = local_logo.read_text(encoding="utf-8")

    out_path = Path(args.out or f"{args.id.replace('@', '_')}.pdf")
    html_doc = build_a3_html(meta, svg_markup, logo_svg, args.id)
    HTML(string=html_doc).write_pdf(str(out_path))
    print(f"Exported A3 Landscape PDF -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

