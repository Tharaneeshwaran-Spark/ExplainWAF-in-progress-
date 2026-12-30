"""ExplainWAF: a small learning firewall that explains its decisions.

Run:   python explainwaf.py        then open http://127.0.0.1:8000
Test:  python explainwaf.py test
"""
import html
import re
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

# Each rule: (name, pattern, score, how to fix the real flaw)
RULES = [
    ("SQL injection", r"'\s*or\s+'?\d+'?\s*=\s*'?\d+", 10, "Use parameterised queries."),
    ("SQL injection", r"\bunion\b.+\bselect\b", 10, "Use parameterised queries."),
    ("Cross-site scripting", r"<\s*script", 10, "Escape output shown on web pages."),
    ("Cross-site scripting", r"\bon(error|load|click)\s*=", 10, "Escape output shown on web pages."),
    ("Path traversal", r"\.\./|\.\.\\", 10, "Never build file paths from user input."),
    ("SQL comment", r"--|/\*", 3, "Use parameterised queries."),
    ("Sensitive file access", r"/etc/passwd", 10, "Restrict which files the app can read."),
]
BLOCK_SCORE = 10   # block at this score or higher
LOG = []           # recent decisions, newest first


def decode(text):
    """Undo URL and HTML encoding so disguised input can be checked."""
    for _ in range(3):
        text = html.unescape(unquote_plus(text))
    return text.lower()


def inspect(text):
    """Return (verdict, score, matched_rules)."""
    clean = decode(text)
    matches = [rule for rule in RULES if re.search(rule[1], clean)]
    score = sum(rule[2] for rule in matches)
    if score >= BLOCK_SCORE:
        verdict = "BLOCKED"
    elif score > 0:
        verdict = "SUSPICIOUS"
    else:
        verdict = "ALLOWED"
    return verdict, score, matches


def page():
    rows = ""
    for text, verdict, score, matches in LOG:
        why = "<br>".join(f"{name}: {fix}" for name, _, _, fix in matches) or "No rule matched"
        rows += (f"<tr><td>{html.escape(text)}</td><td>{verdict}</td>"
                 f"<td>{score}</td><td>{why}</td></tr>")
    return f"""<!doctype html><meta charset="utf-8"><title>ExplainWAF</title>
<style>body{{font-family:sans-serif;margin:2em}}td,th{{border:1px solid #999;padding:6px}}
table{{border-collapse:collapse;margin-top:1em}}</style>
<h1>ExplainWAF</h1>
<form method="get" action="/check">
<input name="q" size="50" placeholder="Type some input"> <button>Check</button></form>
<table><tr><th>Input</th><th>Decision</th><th>Score</th><th>Why, and the fix</th></tr>{rows}</table>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        status = 200
        if url.path == "/check":
            text = parse_qs(url.query).get("q", [""])[0][:500]
            verdict, score, matches = inspect(text)
            LOG.insert(0, (text, verdict, score, matches))
            del LOG[50:]
            if verdict == "BLOCKED":
                status = 403
        body = page().encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def run_tests():
    cases = [
        ("hello world", "ALLOWED"),
        ("O'Brien", "ALLOWED"),
        ("' OR 1=1", "BLOCKED"),
        ("1 UNION SELECT password FROM users", "BLOCKED"),
        ("<script>alert(1)</script>", "BLOCKED"),
        ("%253Cscript%253E", "BLOCKED"),
        ("../../etc/passwd", "BLOCKED"),
        ("wait -- what", "SUSPICIOUS"),
        ("/etc/passwd", "BLOCKED"),
    ]
    passed = 0
    for text, expected in cases:
        got = inspect(text)[0]
        passed += got == expected
        print("PASS" if got == expected else "FAIL", repr(text), got)
    print(f"{passed}/{len(cases)} passed")


if __name__ == "__main__":
    if "test" in sys.argv:
        run_tests()
    else:
        print("Open http://127.0.0.1:8000  (Ctrl+C to stop)")
        HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
