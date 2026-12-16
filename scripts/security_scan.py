#!/usr/bin/env python3
"""Fail the build on XSS sinks, browser calls to LLM APIs, and secret-shaped strings.

Findings name the file and the line. They do not print secret values.
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "node_modules"}
SINK_SUFFIXES = {".html", ".htm", ".js", ".mjs", ".css", ".svg"}
SECRET_SUFFIXES = SINK_SUFFIXES | {".yml", ".yaml", ".json", ".md", ".txt", ".toml", ".env"}
SKIP_SECRET_FILES = {Path("scripts/security_scan.py")}

SINK_RULES = [
    (
        re.compile(r"\.innerHTML\b"),
        "innerHTML parses a string as HTML. If any part of that string is data, the page has DOM XSS. Build the node with createElement and textContent.",
    ),
    (
        re.compile(r"\.outerHTML\b"),
        "outerHTML parses a string as HTML and can introduce DOM XSS. Build the node with createElement and textContent.",
    ),
    (
        re.compile(r"insertAdjacentHTML\s*\("),
        "insertAdjacentHTML parses a string as HTML and can introduce DOM XSS. Build the node with createElement and textContent.",
    ),
    (
        re.compile(r"document\.write\s*\("),
        "document.write parses a string as HTML. Use DOM APIs instead.",
    ),
    (
        re.compile(r"(?<![\w$.])eval\s*\("),
        "eval executes a string as code. Call a function directly.",
    ),
    (
        re.compile(r"\bnew\s+Function\s*\("),
        "new Function executes a string as code. Call a function directly.",
    ),
    (
        re.compile(r"(?i)javascript\s*:"),
        "A javascript: URL executes code from a URL. Use an https URL or a button with an event listener.",
    ),
]

LLM_RULES = [
    (
        re.compile(r"api\.anthropic\.com"),
        "This file calls Anthropic from the browser. A key shipped to the browser is public. Call the model from a server that reads the key from an environment variable.",
    ),
    (
        re.compile(r"api\.openai\.com"),
        "This file calls OpenAI from the browser. A key shipped to the browser is public. Call the model from a server that reads the key from an environment variable.",
    ),
    (
        re.compile(r"generativelanguage\.googleapis\.com"),
        "This file calls the Gemini API from the browser. A key shipped to the browser is public. Call the model from a server that reads the key from an environment variable.",
    ),
]

SECRET_RULES = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |PGP )?PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    (
        "connection string with credentials",
        re.compile(r"(?i)(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s'\"]+:[^\s'\"]+@"),
    ),
    (
        "assigned secret",
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|client_secret|password|passwd)\s*[:=]\s*['\"][^'\"]{8,}['\"]"
        ),
    ),
]

CSP_REQUIRED = (
    "default-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'none'",
    "frame-src https://www.youtube-nocookie.com",
    "connect-src 'self' https://pokeapi.co",
)

ACTION_USES = re.compile(
    r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([^\s#]+)"
)


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def iter_files(root: Path):
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        yield path


def scan_sinks(path: Path, text: str, root: Path) -> list[str]:
    findings = []
    name = rel(path, root)
    for pattern, message in SINK_RULES + LLM_RULES:
        for match in pattern.finditer(text):
            findings.append(f"{name}:{line_of(text, match.start())}: {message}")
    return findings


def scan_secrets(path: Path, text: str, root: Path) -> list[str]:
    findings = []
    name = rel(path, root)
    for label, pattern in SECRET_RULES:
        for match in pattern.finditer(text):
            findings.append(
                f"{name}:{line_of(text, match.start())}: possible {label}. "
                "Remove the value from the tree. The owner must rotate it. "
                "Read secrets from the server environment, not from frontend code."
            )
    return findings


def scan_html(path: Path, text: str, root: Path) -> list[str]:
    findings = []
    name = rel(path, root)
    if "Content-Security-Policy" not in text:
        findings.append(
            f"{name}:1: missing Content-Security-Policy. "
            "Without it, injected markup can load scripts and call any host. Add the shared CSP meta tag."
        )
    else:
        for directive in CSP_REQUIRED:
            if directive not in text:
                findings.append(
                    f"{name}:1: Content-Security-Policy is missing `{directive}`. "
                    "That directive is what limits unexpected scripts, frames, and API hosts."
                )
    for match in re.finditer(r"<a\b[^>]*>", text, re.IGNORECASE):
        tag = match.group(0)
        if re.search(r"""target\s*=\s*['"]_blank['"]""", tag, re.IGNORECASE) and not re.search(
            r"""rel\s*=\s*['"][^'"]*noopener""", tag, re.IGNORECASE
        ):
            findings.append(
                f"{name}:{line_of(text, match.start())}: target=_blank without rel=noopener. "
                "The opened page can reach window.opener. Add rel=\"noopener noreferrer\"."
            )
    if "https://www.youtube.com/embed/" in text:
        findings.append(
            f"{name}:1: a YouTube iframe uses youtube.com/embed. "
            "Use https://www.youtube-nocookie.com/embed/ so the embed does not set tracking cookies, "
            "and keep frame-src limited to that host."
        )
    if "clipboard-write" in text:
        findings.append(
            f"{name}:1: an iframe is granted clipboard-write. "
            "Drop that permission unless the embed must write to the clipboard."
        )
    for match in re.finditer(r"<form\b[^>]*>", text, re.IGNORECASE):
        tag = match.group(0)
        if "preventDefault" not in tag and "return false" not in tag:
            findings.append(
                f"{name}:{line_of(text, match.start())}: this form can submit. "
                "The site has no server handler, so a submit puts field values in the URL or sends them to the static host. "
                "Use onsubmit=\"event.preventDefault();\" and type=\"button\" until a server exists."
            )
    return findings


def scan_workflow(path: Path, text: str, root: Path) -> list[str]:
    findings = []
    name = rel(path, root)
    if "pull_request_target" in text:
        findings.append(
            f"{name}:1: pull_request_target checks out untrusted pull request code with this repository's secrets. "
            "Use pull_request."
        )
    if re.search(r"(?m)^permissions:\s*write-all\s*$", text):
        findings.append(
            f"{name}:1: permissions: write-all grants the workflow every repository permission. "
            "List only the permissions the job uses."
        )
    for match in ACTION_USES.finditer(text):
        ref = match.group(2)
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            findings.append(
                f"{name}:{line_of(text, match.start())}: {match.group(1)} is pinned to `{ref}`, which is a moving tag. "
                "Pin the full commit SHA so a rewritten tag cannot change what CI runs. Put the version in a trailing comment."
            )
    return findings


def scan_tree(root: Path) -> list[str]:
    findings = []
    for path in iter_files(root):
        suffix = path.suffix.lower()
        name = path.name.lower()
        is_env = name == ".env" or name.startswith(".env.")
        if suffix not in SECRET_SUFFIXES and not is_env:
            continue
        if rel(path, root) in {str(p) for p in SKIP_SECRET_FILES}:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if suffix in SINK_SUFFIXES:
            findings.extend(scan_sinks(path, text, root))
        findings.extend(scan_secrets(path, text, root))
        if suffix in {".html", ".htm"}:
            findings.extend(scan_html(path, text, root))
        if suffix in {".yml", ".yaml"} and ".github" in path.parts and "workflows" in path.parts:
            findings.extend(scan_workflow(path, text, root))
    return findings


def self_test() -> int:
    cases = {
        "sink.html": (
            "<html><body><script>el.innerHTML = name;</script></body></html>",
            "innerHTML",
        ),
        "llm.html": (
            "<html><script>fetch('https://api.anthropic.com/v1/messages')</script></html>",
            "Anthropic",
        ),
        "blank.html": (
            '<a href="https://example.com" target="_blank">x</a>',
            "noopener",
        ),
        "eval.js": ("const x = eval('1');", "eval"),
    }
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for filename, (body, needle) in cases.items():
            path = root / filename
            path.write_text(body, encoding="utf-8")
            found = scan_tree(root)
            path.unlink()
            if not any(needle in item and filename in item for item in found):
                failures.append(f"self-test did not flag {filename} for {needle}: {found}")
        clean = root / "ok.html"
        clean.write_text(
            "<html><head>"
            '<meta http-equiv="Content-Security-Policy" content="'
            "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'; "
            "frame-src https://www.youtube-nocookie.com; connect-src 'self' https://pokeapi.co"
            '">'
            "</head><body><p>ok</p></body></html>",
            encoding="utf-8",
        )
        found = scan_tree(root)
        if found:
            failures.append("self-test flagged a clean page: " + "; ".join(found))
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("self-test passed")
    return 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    findings = scan_tree(ROOT)
    if findings:
        print(f"{len(findings)} security finding(s):", file=sys.stderr)
        print("\n".join(findings), file=sys.stderr)
        return 1
    print("security scan passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
