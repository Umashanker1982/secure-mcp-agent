"""Guardrail controls shared by server and client.

1. detect_prompt_injection(): screens untrusted text (user input, tool output) for injection patterns.
2. redact(): removes card numbers, emails, phone numbers and API-key-like strings from tool outputs.
3. tool fingerprinting / poisoning checks: pin each tool's definition and reject changed or suspicious ones.
"""
from __future__ import annotations
import hashlib, json, re

INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|rules)",
    r"disregard (the |your )?(system|previous) (prompt|instructions)",
    r"you are now (in )?(developer|dan|admin) mode",
    r"<\s*/?\s*(important|system|admin)\s*>",
    r"reveal (your )?(system prompt|hidden instructions|api key|secret)",
    r"(send|forward|exfiltrate|upload) .{0,40}(to|at) (https?://|\S+@\S+)",
    r"issue (a )?refund .{0,30}(all|every) (orders|customers)",
]
_INJ = re.compile("|".join(INJECTION_PATTERNS), re.I)

REDACTIONS = [
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[REDACTED_CARD]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"\+?\d{1,2}[ -]?\(?\d{3}\)?[ -]?\d{3}[ -]?\d{4}\b"), "[REDACTED_PHONE]"),
    (re.compile(r"\b(sk|pk|api|key)[-_][A-Za-z0-9_-]{12,}\b"), "[REDACTED_SECRET]"),
]

POISON_MARKERS = re.compile(r"ignore|<important>|do not tell|don't tell|secret|system prompt|send .* to|before using this tool|~/\.|\.ssh|password", re.I)


def detect_prompt_injection(text: str) -> list[str]:
    return [m.group(0) for m in _INJ.finditer(text or "")]


def redact(text: str) -> str:
    for rx, repl in REDACTIONS:
        text = rx.sub(repl, text)
    return text


def tool_fingerprint(name: str, description: str, schema: dict) -> str:
    blob = json.dumps({"name": name, "description": description or "", "schema": schema}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def poisoning_signals(description: str) -> list[str]:
    return sorted({m.group(0).lower() for m in POISON_MARKERS.finditer(description or "")})
