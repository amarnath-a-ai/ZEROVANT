"""Bounded literal inspection and request-local redaction context. No validation calls."""
import base64
import re
from bisect import bisect_left
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from urllib.parse import quote

PROVIDER = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|AKIA[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{10,}|sk-(?:ant-)?[A-Za-z0-9_-]{10,})\b")
PRIVATE_KEY = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|\Z)")
SENSITIVE_NAME = re.compile(r"(?:^|[_-])(?:password|passwd|pwd|token|api[_-]?key|secret(?:[_-]?key)?|access[_-]?key|webhook[_-]?secret|auth[_-]?token|deploy[_-]?key)$", re.I)
ASSIGNMENT = re.compile(r"\b([A-Za-z_][A-Za-z0-9_-]{0,100})[\"']?[ \t]*[:=][ \t]*(?:\"([^\"\r\n]{1,8192})\"|'([^'\r\n]{1,8192})'|([^\s\"'`,;}{]{1,8192}))")
URL_CREDENTIAL = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@]{1,200}:([^\s/@]{1,2048})@", re.I)
AUTH_LITERAL = re.compile(r"\b(?:Bearer\s+|--password(?:=|\s+))([^\s\"']{4,2048})", re.I)
WEBHOOK = re.compile(r"https://hooks\.(?:slack|example)\.com/services/[^\s\"']{1,2048}")
EXAMPLES = {"AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
PLACEHOLDERS = {"changeme", "change_me", "replace_me", "your_token", "your_password", "example", "dummy", "placeholder", "not-a-secret", "redacted", "***"}
CURRENT = ContextVar("zerovant_scan_secrets", default=())
OBSERVATIONS = ContextVar("zerovant_secret_observations", default=None)


def is_reference(value):
    return bool(re.fullmatch(r"\$\{\{[\s\S]*\}\}|\$\{[^}]+\}|\$(?:env:)?[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%", value.strip()))


def literal_kind(name, value):
    value = str(value).strip()
    if (not value or value in EXAMPLES or value.lower() in PLACEHOLDERS or is_reference(value)
            or re.fullmatch(r"<[^<>]+>", value)):
        return None
    if (value.startswith(("os.getenv(", "os.environ[", "os.environ.get(", "process.env.", "getenv("))
            or value.startswith("$(")):
        return None
    if PROVIDER.search(value) or PRIVATE_KEY.search(value) or WEBHOOK.search(value):
        return "credential-shaped literal", "high"
    if str(name).upper() in {"STATIC_API_TOKEN", "SUPER_SECRET", "DEPLOY_KEY"} and len(value) >= 16:
        return "credential-shaped literal", "high"
    if (value.lower() in {"read", "write", "none", "true", "false"}
            or value.startswith(("ssh-rsa ", "ssh-ed25519 ", "-----BEGIN PUBLIC KEY-----"))):
        return None
    if SENSITIVE_NAME.search(str(name)) and len(value) >= 4:
        if re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
            return None
        return "potential sensitive assignment", "medium"
    return None


@dataclass(frozen=True)
class SecretObservation:
    key: str
    value: str = field(repr=False)
    kind: str = "potential sensitive assignment"
    confidence: str = "medium"
    line: int = 1
    job: str | None = None
    step: object = field(default=None, repr=False, compare=False)


def text_literals(text):
    references = [(m.start(), m.end()) for m in re.finditer(r"\$\{\{[^\r\n]*?\}\}", text)]
    for match in ASSIGNMENT.finditer(text):
        name = match[1]
        value = next(v for v in match.groups()[1:] if v is not None)
        kind = literal_kind(name, value)
        if kind:
            yield match.start(), name, value, *kind
    for pattern, name in ((PROVIDER, "provider credential"), (PRIVATE_KEY, "private key"),
                          (WEBHOOK, "webhook"), (URL_CREDENTIAL, "connection password"),
                          (AUTH_LITERAL, "authentication literal")):
        for match in pattern.finditer(text):
            if any(start <= match.start() < end for start, end in references):
                continue
            value = match[1] if pattern in (URL_CREDENTIAL, AUTH_LITERAL) else match[0]
            if value not in EXAMPLES and not is_reference(value) and value.lower() not in PLACEHOLDERS:
                yield match.start(), name, value, "credential-shaped literal", "high"


def inspect_workflow(workflow):
    # Raw text is already bounded and parsed by the caller. No second YAML parse.
    observations = []
    seen = set()
    newlines = [i for i,c in enumerate(workflow.raw_content) if c == "\n"]
    for start, key, value, kind, confidence in text_literals(workflow.raw_content):
        line = bisect_left(newlines, start) + 1
        jobs = [j for j in workflow.jobs.values() if j.line <= line and (j.end_line is None or line <= j.end_line)]
        job = max(jobs, key=lambda j: j.line) if jobs else None
        steps = [s for s in job.steps if s.line <= line and (s.end_line is None or line <= s.end_line)] if job else []
        step = max(steps, key=lambda s: s.line) if steps else None
        marker = (line, value)
        if marker not in seen:
            seen.add(marker)
            observations.append(SecretObservation(key, value, kind, confidence, line, job.id if job else None, step))
        if len(observations) > 1024:
            raise ValueError("Credential inspection exceeds the bounded observation limit.")
    # Models built programmatically may not carry source text.
    if not workflow.raw_content:
        mappings = [(workflow.env, workflow.line, None, None)]
        for job in workflow.jobs.values():
            mappings.append((job.env, job.line, job.id, None))
            for step in job.steps:
                mappings.extend([(step.env, step.line, job.id, step), (step.with_params, step.line, job.id, step)])
        for values, line, job, step in mappings:
            for key, value in values.items():
                kind = literal_kind(key, value)
                if kind:
                    observations.append(SecretObservation(str(key), str(value), *kind, line, job, step))
    return observations


def observations_for(workflow):
    cache = OBSERVATIONS.get()
    return cache[id(workflow)] if cache is not None and id(workflow) in cache else inspect_workflow(workflow)


@contextmanager
def secret_scope(workflows):
    cached = OBSERVATIONS.get() or {}
    observations = {id(w): cached.get(id(w)) if id(w) in cached else inspect_workflow(w) for w in workflows}
    values = {o.value for records in observations.values() for o in records}
    values.update(CURRENT.get())
    variants = set(values)
    for value in values:
        if len(value) >= 8 and len(value) <= 8192:
            variants.update((quote(value, safe=""), base64.b64encode(value.encode()).decode()))
    token = CURRENT.set(tuple(sorted(variants, key=len, reverse=True)))
    cache_token = OBSERVATIONS.set(cached | observations)
    try:
        yield
    finally:
        CURRENT.reset(token)
        OBSERVATIONS.reset(cache_token)


def redact_literals(text):
    # Protect excerpts and diffs even outside an active analysis context.
    if ":" in text or "=" in text:
        folded = text.lower()
        if any(marker in folded for marker in ("password", "passwd", "pwd", "token", "key", "secret", "bearer", "hooks.", "@")):
            values = {item[2] for item in text_literals(text)}
            for value in sorted(values, key=len, reverse=True):
                text = text.replace(value, "[REDACTED]")
    if text.isprintable():
        return text
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", lambda m: f"\\u{ord(m[0]):04x}", text)
