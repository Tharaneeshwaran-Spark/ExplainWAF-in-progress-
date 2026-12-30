# ExplainWAF (in progress)

A small Python learning project that checks text input for common web attacks and explains why it was flagged. Built with AI assistance.

![ExplainWAF screenshot](screenshot.png)

## What it does

- Decodes URL and HTML encoding before checking input
- Matches rules for SQL injection, cross-site scripting and path traversal
- Scores each input: ALLOWED, SUSPICIOUS or BLOCKED
- Shows the matching rule and how to fix the underlying flaw

## How to run

Requires Python 3. No extra packages.

    python explainwaf.py

Then open http://127.0.0.1:8000

Run the tests:

    python explainwaf.py test

## Limitations

- A learning demo, not a full WAF
- Not yet a reverse proxy: it only checks input typed into its own page
- Simple rules that are easy to bypass. For example, `' OR 'a'='a` is not detected
- Can flag harmless text, such as `wait -- what`
- For local use only

## Next steps

- Improve the SQL injection rules
- Add a reverse proxy to protect a test app
