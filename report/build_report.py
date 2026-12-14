"""Builds the capstone report.

Fills {{metric.path|fmt}} placeholders in report_template.md with the real numbers from
outputs/metrics.json, writes Capstone_Report.md, and converts it to Capstone_Report.docx
(with embedded figures) using python-docx.

    python report/build_report.py
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from docx import Document  # noqa: E402
from docx.enum.table import WD_TABLE_ALIGNMENT  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Pt, Cm, RGBColor  # noqa: E402

TEMPLATE = ROOT / "report" / "report_template.md"
OUT_MD = ROOT / "report" / "Capstone_Report.md"
OUT_DOCX = ROOT / "report" / "Capstone_Report.docx"


# --------------------------------------------------------------------------- fill
def resolve(metrics, path):
    cur = metrics
    for part in [p.replace("\\.", ".") for p in re.split(r"(?<!\\)\.", path)]:
        cur = cur[int(part)] if isinstance(cur, list) else cur[part]
    return cur


def fmt(v, f):
    if f == "pct":
        return f"{v * 100:.1f}%"
    if f == "pct0":
        return f"{v * 100:.0f}%"
    if f == "f3":
        return f"{v:.3f}"
    if f == "f2":
        return f"{v:.2f}"
    if f == "f1":
        return f"{v:.1f}"
    if f == "int":
        return f"{int(round(v)):,}"
    return str(v)


def fill(text, metrics):
    def sub(m):
        path, _, f = m.group(1).partition("|")
        return fmt(resolve(metrics, path.strip()), f.strip())
    return re.sub(r"\{\{([^}]+)\}\}", sub, text)


# --------------------------------------------------------------------------- docx
INLINE = re.compile(r"(\*\*.+?\*\*|`.+?`|\*[^*\s][^*]*?\*)")


def add_runs(par, text, size=None, color=None):
    for tok in INLINE.split(text):
        if not tok:
            continue
        if tok.startswith("**") and tok.endswith("**"):
            r = par.add_run(tok[2:-2]); r.bold = True
        elif tok.startswith("`") and tok.endswith("`"):
            r = par.add_run(tok[1:-1]); r.font.name = "Consolas"; r.font.size = Pt(9)
        elif tok.startswith("*") and tok.endswith("*") and len(tok) > 2:
            r = par.add_run(tok[1:-1]); r.italic = True
        else:
            r = par.add_run(tok)
        if size:
            r.font.size = Pt(size)
        if color:
            r.font.color.rgb = RGBColor.from_string(color)


def shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def add_table(doc, rows):
    header = [c.strip() for c in rows[0].strip().strip("|").split("|")]
    body = [[c.strip() for c in r.strip().strip("|").split("|")] for r in rows[2:]]
    t = doc.add_table(rows=1 + len(body), cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for j, h in enumerate(header):
        c = t.rows[0].cells[j]
        c.text = ""
        add_runs(c.paragraphs[0], h, size=9)
        for r in c.paragraphs[0].runs:
            r.bold = True
        shade(c, "DCE8F7")
    for i, row in enumerate(body, 1):
        for j in range(len(header)):
            c = t.rows[i].cells[j]
            c.text = ""
            add_runs(c.paragraphs[0], row[j] if j < len(row) else "", size=9)
    doc.add_paragraph()


def to_docx(md_text):
    doc = Document()
    st = doc.styles["Normal"]
    st.font.name = "Calibri"; st.font.size = Pt(11)
    for s in doc.sections:
        s.left_margin = s.right_margin = Cm(2.2)
        s.top_margin = s.bottom_margin = Cm(2.0)
    lines = md_text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        s = line.strip()
        if s == "<!-- pagebreak -->":
            doc.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
        elif s.startswith("<!--"):
            pass
        elif s.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i]); i += 1
            p = doc.add_paragraph()
            r = p.add_run("\n".join(buf)); r.font.name = "Consolas"; r.font.size = Pt(8.5)
            p.paragraph_format.left_indent = Cm(0.5)
        elif s.startswith("# "):
            h = doc.add_heading(level=0 if i < 3 else 1)
            add_runs(h, s[2:])
        elif s.startswith("## "):
            add_runs(doc.add_heading(level=1), s[3:])
        elif s.startswith("### "):
            add_runs(doc.add_heading(level=2), s[4:])
        elif s.startswith("#### "):
            add_runs(doc.add_heading(level=3), s[5:])
        elif s.startswith("!["):
            m = re.match(r"!\[(.*?)\]\((.*?)\)", s)
            img = (OUT_MD.parent / m.group(2)).resolve()
            if img.exists():
                doc.add_picture(str(img), width=Cm(16))
                doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
            cap = doc.add_paragraph()
            add_runs(cap, m.group(1), size=9, color="555555")
            cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
        elif s.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(lines[i]); i += 1
            add_table(doc, rows)
            continue
        elif re.match(r"^\s*[-*] ", line):
            lvl = (len(line) - len(line.lstrip())) // 2
            p = doc.add_paragraph(style="List Bullet 2" if lvl else "List Bullet")
            add_runs(p, re.sub(r"^\s*[-*] ", "", line))
        elif re.match(r"^\d+\. ", s):
            p = doc.add_paragraph(style="List Number")
            add_runs(p, re.sub(r"^\d+\. ", "", s))
        elif s.startswith("> "):
            p = doc.add_paragraph()
            p.paragraph_format.left_indent = Cm(0.8)
            add_runs(p, s[2:], color="333333")
        elif s:
            buf = [s]
            while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(
                    r"^(\s*[-*] |\d+\. |#|\||!\[|```|> |<!--)", lines[i + 1].strip()):
                i += 1
                buf.append(lines[i].strip())
            add_runs(doc.add_paragraph(), " ".join(buf))
        i += 1
    doc.save(OUT_DOCX)


def main():
    metrics = json.loads((ROOT / "outputs" / "metrics.json").read_text(encoding="utf-8"))
    md = fill(TEMPLATE.read_text(encoding="utf-8"), metrics)
    # insert the verbatim stakeholder explanation produced by the pipeline
    summary = metrics["xai_showcase"]["summary"]
    actions = "\n".join(f"- {a['action']} - " + ("done automatically" if a["mode"] == "AUTO"
                                                   else "waiting for analyst approval")
                        for a in metrics["xai_showcase"]["actions"])
    quoted = "\n".join("> " + l if l.strip() else ">" for l in (summary + "\n\n**What happens next:**\n" + actions).splitlines())
    md = md.replace("<<STAKEHOLDER_EXPLANATION>>", quoted)
    OUT_MD.write_text(md, encoding="utf-8")
    to_docx(md)
    print(f"Wrote {OUT_MD}\nWrote {OUT_DOCX}")


if __name__ == "__main__":
    main()
