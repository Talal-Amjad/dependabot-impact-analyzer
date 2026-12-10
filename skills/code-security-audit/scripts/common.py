"""Minimal shared helpers (render_pdf.py is shared with the dependabot-impact-analyzer skill)."""
import sys


def log(msg):
    print(msg, file=sys.stderr)
