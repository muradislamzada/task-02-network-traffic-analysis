#!/usr/bin/env python3
"""README.md -> PDF hesabati. NV ProjectLab portfolio tapshiriqlari ucun
umumi render skripti (hamisinda eyni skelet istifade olunur).

Teleb olunan paketler: pip install -r scripts/requirements.txt
Ishe salinma:          python scripts/render_report_pdf.py
"""
from __future__ import annotations

import pathlib
import sys

import markdown2
from xhtml2pdf import pisa

ROOT = pathlib.Path(__file__).resolve().parent.parent
FONTS = (pathlib.Path(__file__).resolve().parent / "fonts").as_posix()

README = ROOT / "README.md"
OUTPUT_NAME = "Task02_Network_Traffic_Analysis_Report.pdf"


def markdown_to_html(md_text: str) -> str:
    # Hesabatda icra olunan emr blokalari cox genish ola biler; PDF-de
    # sehifeyi partlatmasin deye uzun setirleri qirmiriq, sadece font
    # kicildiririk (asagidaki CSS-de .
    html_body = markdown2.markdown(
        md_text,
        extras=[
            "tables",
            "fenced-code-blocks",
            "break-on-newline",
            "header-ids",
            "strike",
        ],
    )
    return html_body


def wrap_html(body: str, title: str) -> str:
    return f"""<html>
<head>
<meta charset="utf-8">
<style>
@font-face {{ font-family: 'DejaVu'; src: url('{FONTS}/DejaVuSans.ttf'); }}
@font-face {{ font-family: 'DejaVu'; src: url('{FONTS}/DejaVuSans-Bold.ttf'); font-weight: bold; }}
@font-face {{ font-family: 'DejaVuMono'; src: url('{FONTS}/DejaVuSansMono.ttf'); }}
@page {{ size: A4; margin: 1.6cm; }}
body {{ font-family: 'DejaVu'; font-size: 9.5px; line-height: 1.4; color: #1a1a1a; }}
h1 {{ font-size: 20px; border-bottom: 2px solid #1a1a1a; padding-bottom: 6px; }}
h2 {{ font-size: 15px; margin-top: 18px; border-bottom: 1px solid #999; padding-bottom: 3px; }}
h3 {{ font-size: 12.5px; margin-top: 14px; }}
table {{ width: 100%; margin: 8px 0; }}
td, th {{ border: 0.5px solid #555; padding: 3px 5px; font-size: 9px; text-align: left; }}
th {{ background-color: #e8e8e8; }}
pre {{ background-color: #f0f0f0; padding: 6px; font-size: 8px; }}
pre, code {{ font-family: 'DejaVuMono'; }}
blockquote {{ border-left: 3px solid #999; margin: 6px 0; padding-left: 10px; color: #333; }}
a {{ color: #1a4fa0; }}
hr {{ border: none; border-top: 1px solid #ccc; margin: 10px 0; }}
</style>
</head>
<body>{body}</body>
</html>"""


def main() -> int:
    if not README.exists():
        print(f"README tapilmadi: {README}", file=sys.stderr)
        return 1

    md_text = README.read_text(encoding="utf-8")
    # Mundericat linklerini (#basliq) PDF-de href kimi saxlayiriq, xhtml2pdf
    # sehife-daxili anchor-lari deqiq izlemir, amma bu PDF oxunushunu pozmur.
    html_body = markdown_to_html(md_text)
    html = wrap_html(html_body, title="NV ProjectLab")

    out_path = ROOT / OUTPUT_NAME
    with open(out_path, "wb") as f:
        result = pisa.CreatePDF(html, dest=f, encoding="utf-8")

    if result.err:
        print("PDF yaradilarken xeta bash verdi.", file=sys.stderr)
        return 1

    print(f"Yaradildi: {out_path} ({out_path.stat().st_size} bayt)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
