"""Render report/Capstone_Report.md to report/Capstone_Report.pdf with ReportLab.

    python report/build_pdf.py      (run build_report.py first)
"""
import re
from pathlib import Path

import matplotlib
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.fonts import addMapping
from reportlab.platypus import (BaseDocTemplate, Frame, PageTemplate, Paragraph, Spacer, Table, TableStyle,
                                Image, PageBreak, CondPageBreak, Preformatted, ListFlowable, ListItem, KeepTogether)

ROOT = Path(__file__).resolve().parents[1]
MD = ROOT / "report" / "Capstone_Report.md"
PDF = ROOT / "report" / "Capstone_Report.pdf"

# DejaVu ships with matplotlib and covers ≥ → × – etc.
FD = Path(matplotlib.get_data_path()) / "fonts" / "ttf"
for name, file in (("DV", "DejaVuSans.ttf"), ("DV-B", "DejaVuSans-Bold.ttf"), ("DV-I", "DejaVuSans-Oblique.ttf"),
                   ("DV-BI", "DejaVuSans-BoldOblique.ttf"), ("DVM", "DejaVuSansMono.ttf")):
    pdfmetrics.registerFont(TTFont(name, str(FD / file)))
addMapping("DV", 0, 0, "DV"); addMapping("DV", 1, 0, "DV-B"); addMapping("DV", 0, 1, "DV-I"); addMapping("DV", 1, 1, "DV-BI")

INK, INK2, ACCENT, RULE, HEAD_BG = (colors.HexColor(c) for c in ("#191919", "#555555", "#1f5fae", "#c9c9c9", "#dce8f7"))
S = {
    "title": ParagraphStyle("title", fontName="DV-B", fontSize=22, leading=28, textColor=INK, alignment=TA_CENTER,
                            spaceAfter=18),
    "h1": ParagraphStyle("h1", fontName="DV-B", fontSize=15, leading=19, textColor=ACCENT, spaceBefore=10, spaceAfter=8),
    "h2": ParagraphStyle("h2", fontName="DV-B", fontSize=12, leading=16, textColor=INK, spaceBefore=8, spaceAfter=5),
    "h3": ParagraphStyle("h3", fontName="DV-B", fontSize=10.5, leading=14, textColor=INK, spaceBefore=6, spaceAfter=4),
    "body": ParagraphStyle("body", fontName="DV", fontSize=9.6, leading=13.6, textColor=INK, spaceAfter=6),
    "cover": ParagraphStyle("cover", fontName="DV", fontSize=12, leading=18, textColor=INK, alignment=TA_CENTER,
                            spaceAfter=6),
    "cell": ParagraphStyle("cell", fontName="DV", fontSize=8, leading=10.4, textColor=INK),
    "cellh": ParagraphStyle("cellh", fontName="DV-B", fontSize=8, leading=10.4, textColor=INK),
    "cap": ParagraphStyle("cap", fontName="DV-I", fontSize=8.5, leading=11, textColor=INK2, alignment=TA_CENTER,
                          spaceAfter=10),
    "quote": ParagraphStyle("quote", fontName="DV", fontSize=9.4, leading=13.2, textColor=INK, leftIndent=10,
                            rightIndent=6, spaceAfter=2),
    "code": ParagraphStyle("code", fontName="DVM", fontSize=7.6, leading=9.8, textColor=INK, leftIndent=8),
}


def inline(t):
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"`([^`]+)`", r'<font name="DVM" size="8.2">\1</font>', t)
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    t = re.sub(r"(?<![\w*])\*([^*\s][^*]*?)\*(?![\w*])", r"<i>\1</i>", t)
    return t


def table(rows, width):
    split = lambda r: [c.strip() for c in r.strip().strip("|").split("|")]
    head, body = split(rows[0]), [split(r) for r in rows[2:]]
    n = len(head)
    data = [[Paragraph(inline(h), S["cellh"]) for h in head]]
    data += [[Paragraph(inline(r[j] if j < len(r) else ""), S["cell"]) for j in range(n)] for r in body]
    # column widths proportional to content length (bounded)
    lens = [max(len(re.sub(r"[*`]", "", (r[j] if j < len(r) else ""))) for r in [head] + body) for j in range(n)]
    lens = [min(max(l, 6), 70) for l in lens]
    cw = [width * l / sum(lens) for l in lens]
    t = Table(data, colWidths=cw, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG), ("GRID", (0, 0), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3), ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    return t


def build():
    lines = MD.read_text(encoding="utf-8").splitlines()
    doc = BaseDocTemplate(str(PDF), pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=1.8 * cm,
                          bottomMargin=1.8 * cm, title="AI-TDPS Capstone Report", author="Saksham Kumar")
    W = doc.width

    def footer(c, d):
        if d.page == 1:
            return
        c.saveState()
        c.setFont("DV", 7.5); c.setFillColor(INK2)
        c.drawString(2 * cm, 1.1 * cm, "AI-TDPS - AI-Based Threat Detection & Prevention System | Saksham Kumar (2301730151)")
        c.drawRightString(A4[0] - 2 * cm, 1.1 * cm, f"Page {d.page}")
        c.restoreState()

    doc.addPageTemplates([PageTemplate(frames=[Frame(doc.leftMargin, doc.bottomMargin, W, doc.height, id="f")],
                                       onPage=footer)])
    story, i, cover, breaks = [], 0, True, 0
    while i < len(lines):
        s = lines[i].strip()
        if s == "<!-- pagebreak -->":
            # hard break after the cover and the rubric page; elsewhere only break if < 7 cm remain
            story.append(PageBreak() if breaks < 2 else CondPageBreak(7 * cm))
            if breaks >= 2:
                story.append(Spacer(1, 10))
            breaks += 1
            cover = False
        elif s.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i]); i += 1
            story.append(Preformatted("\n".join(buf), S["code"]))
            story.append(Spacer(1, 6))
        elif s.startswith("# "):
            story += [Spacer(1, 5 * cm), Paragraph(inline(s[2:]), S["title"]), Spacer(1, 1 * cm)]
        elif s.startswith("## "):
            story.append(Paragraph(inline(s[3:]), S["h1"]))
        elif s.startswith("### "):
            story.append(Paragraph(inline(s[4:]), S["h2"]))
        elif s.startswith("#### "):
            story.append(Paragraph(inline(s[5:]), S["h3"]))
        elif s.startswith("!["):
            m = re.match(r"!\[(.*?)\]\((.*?)\)", s)
            p = (MD.parent / m.group(2)).resolve()
            img = Image(str(p))
            scale = min(W / img.imageWidth, 13.5 * cm / img.imageHeight)
            img.drawWidth, img.drawHeight = img.imageWidth * scale, img.imageHeight * scale
            story.append(KeepTogether([img, Paragraph(inline(m.group(1)), S["cap"])]))
        elif s.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(lines[i]); i += 1
            story += [table(rows, W), Spacer(1, 8)]
            continue
        elif s.startswith(">"):
            buf = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                buf.append(lines[i].strip()[1:].strip()); i += 1
            paras = [Paragraph(inline(b), S["quote"]) if b else Spacer(1, 4) for b in buf]
            box = Table([[paras]], colWidths=[W])
            box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f3f6fa")),
                                     ("LINEBEFORE", (0, 0), (0, -1), 2.5, ACCENT),
                                     ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
            story += [box, Spacer(1, 8)]
            continue
        elif re.match(r"^\s*[-*] ", lines[i]) or re.match(r"^\d+\. ", s):
            numbered = bool(re.match(r"^\d+\. ", s))
            items = []
            while i < len(lines) and (re.match(r"^\s*[-*] ", lines[i]) or re.match(r"^\s*\d+\. ", lines[i])):
                txt = re.sub(r"^\s*([-*]|\d+\.) ", "", lines[i])
                indent = (len(lines[i]) - len(lines[i].lstrip())) // 2
                items.append(ListItem(Paragraph(inline(txt), S["body"]), leftIndent=14 + 12 * indent))
                i += 1
            story.append(ListFlowable(items, bulletType="1" if numbered else "bullet", start="1" if numbered else None,
                                      bulletFontName="DV", bulletFontSize=8.5, leftIndent=14))
            story.append(Spacer(1, 3))
            continue
        elif s and not s.startswith("<!--"):
            buf = [s]
            while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(
                    r"^(\s*[-*] |\d+\. |#|\||!\[|```|>|<!--)", lines[i + 1].strip()):
                i += 1; buf.append(lines[i].strip())
            story.append(Paragraph(inline(" ".join(buf)), S["cover"] if cover else S["body"]))
        i += 1
    doc.build(story)
    print(f"Wrote {PDF}")


if __name__ == "__main__":
    build()
