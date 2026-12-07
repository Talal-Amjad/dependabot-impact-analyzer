#!/usr/bin/env python3
"""Convert the Markdown deliverables to print-ready HTML and PDF (standard library + any installed browser).

PDF engines tried in order: Chrome/Chromium/Edge (headless), WeasyPrint (python module), wkhtmltopdf.
If none is available the HTML file is still written and can be printed to PDF from any browser (Ctrl+P).

Usage: render_pdf.py file.md [file2.md ...] [--outdir DIR]
"""
import argparse
import html
import os
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import log  # noqa: E402

CSS = """
@page { size: A4 landscape; margin: 12mm; }
body { font-family: -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, 'Noto Sans', 'Segoe UI Emoji', 'Noto Color Emoji', sans-serif;
       font-size: 10.5px; line-height: 1.45; color: #1f2328; max-width: 100%; }
h1 { font-size: 21px; border-bottom: 2px solid #d0d7de; padding-bottom: 6px; }
h2 { font-size: 16px; border-bottom: 1px solid #d0d7de; padding-bottom: 4px; margin-top: 22px; }
h3 { font-size: 13px; margin-top: 18px; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 12px; page-break-inside: auto; }
tr { page-break-inside: avoid; }
th, td { border: 1px solid #d0d7de; padding: 4px 6px; vertical-align: top; text-align: left; }
th { background: #f6f8fa; }
code { font-family: Consolas, 'SFMono-Regular', Menlo, monospace; background: #f3f4f6; padding: 0 3px; border-radius: 3px; font-size: 0.95em; }
pre { background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; padding: 8px 10px; overflow: hidden;
      font-family: Consolas, 'SFMono-Regular', Menlo, 'DejaVu Sans Mono', monospace; font-size: 9px; line-height: 1.25; white-space: pre; }
pre code { background: none; padding: 0; }
hr { border: 0; border-top: 1px solid #d0d7de; margin: 14px 0; }
a { color: #0969da; text-decoration: none; }
ul, ol { padding-left: 20px; }
li.task { list-style: none; margin-left: -18px; }
"""


def inline(text):
    codes = []

    def keep(m):
        codes.append("<code>%s</code>" % html.escape(m.group(1)))
        return "\x00%d\x00" % (len(codes) - 1)

    t = re.sub(r"`([^`]+)`", keep, text)
    br = "\x01"
    t = t.replace("<br>", br)
    t = html.escape(t, quote=False)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![\w*])_(.+?)_(?![\w*])", r"<em>\1</em>", t)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', t)
    t = t.replace(br, "<br>")
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], t)


def md_to_html(md, title):
    out, lines, i = [], md.split("\n"), 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            out.append("<pre><code>%s</code></pre>" % html.escape("\n".join(buf)))
        elif re.match(r"^#{1,6} ", ln):
            n = len(ln) - len(ln.lstrip("#"))
            out.append("<h%d>%s</h%d>" % (n, inline(ln[n + 1:]), n))
        elif ln.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|?\s*$", lines[i + 1]):
            head = [c.strip() for c in ln.strip().strip("|").split("|")]
            rows = []
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append([c.strip() for c in re.split(r"(?<!\\)\|", lines[i].strip().strip("|"))])
                i += 1
            i -= 1
            tb = "<table><thead><tr>%s</tr></thead><tbody>" % "".join("<th>%s</th>" % inline(h) for h in head)
            for r in rows:
                tb += "<tr>%s</tr>" % "".join("<td>%s</td>" % inline(c) for c in r)
            out.append(tb + "</tbody></table>")
        elif re.match(r"^\s*([-*]|\d+\.) ", ln):
            ordered = bool(re.match(r"^\s*\d+\. ", ln))
            items = []
            while i < len(lines) and re.match(r"^\s*([-*]|\d+\.) ", lines[i]):
                body = re.sub(r"^\s*([-*]|\d+\.) ", "", lines[i])
                cont = lines[i].startswith("  ") and not ordered
                body = re.sub(r"^\[ \] ", "☐ ", body)
                items.append(("<li%s>%s</li>" % (' class="task"' if body.startswith("☐") else "", inline(body)), cont))
                i += 1
            i -= 1
            out.append("<%s>%s</%s>" % ("ol" if ordered else "ul", "".join(x for x, _ in items),
                                        "ol" if ordered else "ul"))
        elif ln.strip() == "---":
            out.append("<hr>")
        elif ln.strip():
            para = [ln]
            while i + 1 < len(lines) and lines[i + 1].strip() and not re.match(
                    r"^(#|\||```|\s*([-*]|\d+\.) |---)", lines[i + 1]):
                i += 1
                para.append(lines[i])
            out.append("<p>%s</p>" % inline(" ".join(para)))
        i += 1
    return ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>%s</title><style>%s</style></head>"
            "<body>%s</body></html>" % (html.escape(title), CSS, "\n".join(out)))


def browser_candidates():
    names = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge",
             "microsoft-edge"]
    paths = [shutil.which(n) for n in names]
    for base in filter(None, [os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMFILES(X86)"),
                              os.environ.get("LOCALAPPDATA")]):
        paths += [os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"),
                  os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                  os.path.join(base, "Chromium", "Application", "chrome.exe")]
    paths += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
              "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
              "/Applications/Chromium.app/Contents/MacOS/Chromium"]
    return [p for p in paths if p and os.path.exists(p)]


def to_pdf(html_path, pdf_path):
    """Return the engine name used, or None."""
    url = "file:///" + os.path.abspath(html_path).replace("\\", "/").lstrip("/")
    for exe in browser_candidates():
        with tempfile.TemporaryDirectory() as prof:
            for flag in ("--headless=new", "--headless"):
                cmd = [exe, flag, "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
                       "--user-data-dir=" + prof, "--print-to-pdf=" + os.path.abspath(pdf_path), url]
                try:
                    subprocess.run(cmd, capture_output=True, timeout=120)
                except Exception:  # noqa: BLE001
                    continue
                if os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 1000:
                    return os.path.basename(exe)
    try:
        import weasyprint  # type: ignore
        weasyprint.HTML(filename=html_path).write_pdf(pdf_path)
        return "weasyprint"
    except Exception:  # noqa: BLE001
        pass
    wk = shutil.which("wkhtmltopdf")
    if wk:
        try:
            subprocess.run([wk, "--quiet", "--enable-local-file-access", "-O", "Landscape", html_path, pdf_path],
                           capture_output=True, timeout=120)
            if os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 1000:
                return "wkhtmltopdf"
        except Exception:  # noqa: BLE001
            pass
    return None


def convert(md_path, outdir=None):
    outdir = outdir or os.path.dirname(os.path.abspath(md_path))
    base = os.path.splitext(os.path.basename(md_path))[0]
    md = open(md_path, encoding="utf-8").read()
    title = (re.match(r"^# (.+)", md) or [None, base])[1]
    hp, pp = os.path.join(outdir, base + ".html"), os.path.join(outdir, base + ".pdf")
    open(hp, "w", encoding="utf-8").write(md_to_html(md, title))
    engine = to_pdf(hp, pp)
    if engine:
        log("wrote %s (via %s)" % (pp, engine))
    else:
        log("No PDF engine found (install Chrome/Edge, or `pip install weasyprint`). "
            "Open %s in a browser and use Print -> Save as PDF." % hp)
    return hp, pp if engine else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("markdown", nargs="+")
    ap.add_argument("--outdir")
    a = ap.parse_args()
    for m in a.markdown:
        convert(m, a.outdir)


if __name__ == "__main__":
    main()
