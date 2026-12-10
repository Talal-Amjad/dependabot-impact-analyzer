#!/usr/bin/env python3
"""Convert the Markdown deliverables to print-ready HTML and PDF (standard library + any installed browser).

PDF engines tried in order: Chrome/Chromium/Edge (headless), WeasyPrint, wkhtmltopdf, then a built-in
pure-Python writer, so a PDF is always produced.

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
    import pathlib
    url = pathlib.Path(os.path.abspath(html_path)).as_uri()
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



# ----------------------------------------------------------------------------------------------
# Built-in PDF writer: no browser, no libraries. Used when no PDF engine is installed, so a PDF is
# ALWAYS produced. Layout is simpler than the browser version (emoji become short text labels).
# ----------------------------------------------------------------------------------------------
import zlib  # noqa: E402

_REPL = [("🔴", "[CRITICAL] "), ("🟠", "[HIGH] "), ("🟡", "[MEDIUM] "), ("🟢", "[LOW] "), ("⚪", "[n/a] "),
         ("⚠️", "(!) "), ("⚠", "(!) "), ("☐", "[ ] "), ("⚡", ""), ("→", "->"), ("—", "-"), ("–", "-"),
         ("·", "|"), ("…", "..."), ("├──", "|--"), ("└──", "`--"), ("│", "|"), ("─", "-"), ("├", "|"),
         ("└", "`"), ("✔", "v"), ("≥", ">="), ("≤", "<="), ("“", '"'), ("”", '"'), ("‘", "'"), ("’", "'")]


def _plain(t):
    t = re.sub(r"(?:🔴|🟠|🟡|🟢|⚪)\s+(Critical|High|Medium|Low|CRITICAL|HIGH|MEDIUM|LOW|Unlikely|Possible|Likely|Unknown)",
               r"\1", t)
    t = t.replace("<br>", "\n")
    t = re.sub(r"\*\*(.+?)\*\*", r"\1", t)
    t = re.sub(r"`([^`]+)`", r"\1", t)
    t = re.sub(r"(?<![\w*])_(.+?)_(?![\w*])", r"\1", t)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r"\1 (\2)", t)
    for a, b in _REPL:
        t = t.replace(a, b)
    t = re.sub(r"️", "", t)
    return t.encode("cp1252", "replace").decode("cp1252")


class _Pdf:
    W, H, M = 842.0, 595.0, 34.0

    def __init__(self):
        self.pages, self.ops, self.y = [], [], self.H - self.M
        self.new_page()

    def new_page(self):
        if self.ops:
            self.pages.append("\n".join(self.ops))
        self.ops, self.y = [], self.H - self.M

    @staticmethod
    def esc(t):
        return t.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    def cw(self, font, size):  # conservative average glyph width
        return size * (0.6 if font == "F3" else 0.53 if font == "F2" else 0.5)

    def wrap(self, text, width, font, size):
        out = []
        cap = max(4, int(width / self.cw(font, size)))
        for para in text.split("\n"):
            line = ""
            for word in para.split(" "):
                while len(word) > cap:
                    if line:
                        out.append(line)
                        line = ""
                    out.append(word[:cap])
                    word = word[cap:]
                if len(line) + len(word) + (1 if line else 0) <= cap:
                    line = (line + " " + word) if line else word
                else:
                    out.append(line)
                    line = word
            out.append(line)
        return out

    def text(self, x, y, s, font="F1", size=9, color="0 0 0"):
        self.ops.append("BT %s rg /%s %.1f Tf %.1f %.1f Td (%s) Tj ET" % (color, font, size, x, y, self.esc(s)))

    def rect(self, x, y, w, h, fill=None, stroke=True):
        if fill:
            self.ops.append("%s rg %.1f %.1f %.1f %.1f re f" % (fill, x, y, w, h))
        if stroke:
            self.ops.append("0.8 0.82 0.85 RG 0.5 w %.1f %.1f %.1f %.1f re S" % (x, y, w, h))

    def block(self, text, font="F1", size=9, indent=0, gap=3, color="0 0 0", width=None):
        width = width or (self.W - 2 * self.M - indent)
        lh = size * 1.3
        for ln in self.wrap(text, width, font, size):
            if self.y - lh < self.M:
                self.new_page()
            self.y -= lh
            self.text(self.M + indent, self.y, ln, font, size, color)
        self.y -= gap

    def table(self, head, rows):
        usable = self.W - 2 * self.M
        n = len(head)
        lens = [max([len(_plain(head[i]))] + [min(60, len(max(_plain(r[i]).split("\n"), key=len, default="")))
                                              for r in rows if i < len(r)]) + 4 for i in range(n)]
        tot = float(sum(lens))
        widths = [max(46.0, usable * l / tot) for l in lens]
        k = usable / sum(widths)
        widths = [w * k for w in widths]
        size, lh = 7.5, 7.5 * 1.3

        def draw_row(cells, header=False):
            wrapped = [self.wrap(_plain(c), widths[i] - 6, "F2" if header else "F1", size)
                       for i, c in enumerate(cells[:n])]
            h = max(len(w) for w in wrapped) * lh + 6
            if self.y - h < self.M:
                self.new_page()
                if not header:
                    draw_row(head, True)
            x, top = self.M, self.y
            for i, w in enumerate(wrapped):
                self.rect(x, top - h, widths[i], h, fill="0.96 0.97 0.98" if header else None)
                yy = top - 4 - size
                for ln in w:
                    self.text(x + 3, yy, ln, "F2" if header else "F1", size)
                    yy -= lh
                x += widths[i]
            self.y = top - h

        draw_row(head, True)
        for r in rows:
            draw_row(r + [""] * (n - len(r)))
        self.y -= 8

    def render(self, md):
        lines, i = md.split("\n"), 0
        while i < len(lines):
            ln = lines[i]
            if ln.startswith("```"):
                i += 1
                self.y -= 2
                while i < len(lines) and not lines[i].startswith("```"):
                    self.block(_plain(lines[i]) or " ", "F3", 6.8, 4, gap=0, width=self.W)
                    i += 1
                self.y -= 6
            elif re.match(r"^#{1,6} ", ln):
                n = len(ln) - len(ln.lstrip("#"))
                self.y -= 6 if n > 1 else 0
                self.block(_plain(ln[n + 1:]), "F2", {1: 18, 2: 14, 3: 11}.get(n, 10), gap=5)
            elif ln.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|?\s*$", lines[i + 1]):
                head = [c.strip() for c in ln.strip().strip("|").split("|")]
                rows = []
                i += 2
                while i < len(lines) and lines[i].startswith("|"):
                    rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                    i += 1
                i -= 1
                self.table(head, rows)
            elif re.match(r"^\s*([-*]|\d+\.) ", ln):
                body = re.sub(r"^\s*([-*]|\d+\.) ", "", ln)
                bullet = re.match(r"^\s*(\d+\.)", ln)
                body = re.sub(r"^\[ \] ", "☐ ", body)
                self.block(("%s " % (bullet.group(1) if bullet else "-")) + _plain(body), indent=12, gap=1)
            elif ln.strip() == "---":
                self.y -= 4
            elif ln.strip():
                self.block(_plain(ln), gap=3)
            else:
                self.y -= 3
            i += 1

    def save(self, path):
        self.new_page()
        objs = []

        def add(b):
            objs.append(b)
            return len(objs)

        add(b"")  # 1 catalog (patched below)
        add(b"")  # 2 pages
        f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        f3 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        kids = []
        for p in self.pages:
            data = zlib.compress(p.encode("cp1252", "replace"))
            c = add(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(data) + data + b"\nendstream")
            kids.append(add(("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R /Resources << "
                             "/Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> >> >>" %
                             (self.W, self.H, c, f1, f2, f3)).encode()))
        objs[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objs[1] = ("<< /Type /Pages /Kids [%s] /Count %d >>" % (" ".join("%d 0 R" % k for k in kids),
                                                                  len(kids))).encode()
        out, offs = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for n, o in enumerate(objs, 1):
            offs.append(len(out))
            out += b"%d 0 obj\n" % n + o + b"\nendobj\n"
        x = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        for o in offs:
            out += b"%010d 00000 n \n" % o
        out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
        with open(path, "wb") as fh:
            fh.write(out)


def builtin_pdf(md, pdf_path):
    p = _Pdf()
    p.render(md)
    p.save(pdf_path)
    return "built-in writer"


def convert(md_path, outdir=None):
    outdir = outdir or os.path.dirname(os.path.abspath(md_path))
    base = os.path.splitext(os.path.basename(md_path))[0]
    md = open(md_path, encoding="utf-8").read()
    title = (re.match(r"^# (.+)", md) or [None, base])[1]
    import tempfile
    tmpd = tempfile.mkdtemp(prefix="dia-html-")  # the .html is a temporary build file, never left in outdir
    hp, pp = os.path.join(tmpd, base + ".html"), os.path.join(outdir, base + ".pdf")
    open(hp, "w", encoding="utf-8").write(md_to_html(md, title))
    engine = to_pdf(hp, pp)
    if not engine:
        try:
            engine = builtin_pdf(md, pp)
            log("No browser PDF engine found: used the built-in writer (simpler layout). Install Chrome/Edge "
                "for the full-quality PDF.")
        except Exception as exc:  # noqa: BLE001
            log("PDF could not be created (%s). Open %s in a browser and use Print -> Save as PDF." % (exc, md_path))
            shutil.rmtree(tmpd, ignore_errors=True)
            return None, None
    shutil.rmtree(tmpd, ignore_errors=True)
    log("wrote %s (via %s)" % (pp, engine))
    return None, pp


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("markdown", nargs="+")
    ap.add_argument("--outdir")
    a = ap.parse_args()
    for m in a.markdown:
        convert(m, a.outdir)


if __name__ == "__main__":
    main()
