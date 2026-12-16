"""Bounded token inspection for simple POSIX commands, never a shell evaluator."""
import re
import shlex
from pathlib import PurePosixPath


def supports_posix(workflow, job, step):
    shell = step.shell or job.default_shell or workflow.default_shell
    if shell:
        return shell in {"bash", "sh"}
    labels = str(job.runs_on).lower()
    return "ubuntu" in labels or "macos" in labels


def commands(script):
    # Heredocs, substitutions and shell definitions need a full grammar: defer.
    if any(marker in script for marker in ("<<", "$(`", "$(", "`")):
        return
    if len(script) > 1024 * 1024:
        return
    pending = ""
    start = 0
    for offset, line in enumerate(script.splitlines()):
        if not pending:
            start = offset
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line = pending + line
        pending = ""
        try:
            lexer = shlex.shlex(line, posix=True, punctuation_chars="|&;()<>")
            lexer.whitespace_split = True
            tokens = list(lexer)
        except ValueError:
            continue
        if len(tokens) > 4096 or any(t in {"(", ")", "{", "}"} for t in tokens):
            continue
        part = []
        for token in tokens + [";"]:
            if token in {"|", "||", "&&", ";", "&"}:
                if part:
                    yield start, part, token
                part = []
            else:
                part.append(token)


def executable(tokens):
    tokens = list(tokens)
    while tokens and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", tokens[0]):
        tokens.pop(0)
    if tokens and tokens[0] == "sudo":
        tokens.pop(0)
    if not tokens or tokens[0].startswith("-"):
        return "", []
    return PurePosixPath(tokens[0]).name, tokens[1:]


def tls_bypass(program, args):
    if program not in {"curl", "wget"}:
        return False
    values = {"-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
              "-o", "--output", "-u", "--user", "-A", "--user-agent", "-e", "--referer", "--url",
              "--cacert", "--cert", "--key", "--proxy", "-K", "--config", "-X", "--request",
              "-F", "--form", "--cookie", "-b", "--ca-certificate"}
    iterator = iter(args)
    insecure = False
    # An unknown option could consume the next token as its argument.
    # Do not use a later negation as proof of safety in that segment.
    known_arguments = True
    for arg in iterator:
        if arg == "--":
            break
        if arg in values:
            value = next(iterator, "")
            if arg in {"-K", "--config"} or any(marker in value for marker in ("$", "*", "?", "[", "{")):
                known_arguments = False
            continue
        if program == "wget" and arg == "--no-check-certificate":
            return True
        if program != "curl":
            continue
        if arg in {"--next", "-:"}:
            if insecure:
                return True
            known_arguments = True
        elif arg == "--no-insecure" and known_arguments:
            insecure = False
        elif arg == "--insecure" or re.fullmatch(r"-[fsSLkIv]*k[fsSLkIv]*", arg):
            insecure = True
        elif (
            arg.startswith("-") and not re.fullmatch(r"-[fsSLIv]+", arg)
            or any(marker in arg for marker in ("$", "*", "?", "[", "{"))
        ):
            known_arguments = False
    return insecure


def world_write(args):
    mode = None
    for index, arg in enumerate(args):
        if arg.startswith("--reference"):
            return False
        if arg.startswith("-") and arg != "--":
            continue
        if arg == "--":
            continue
        mode = arg
        paths = args[index+1:]
        break
    if not mode or not paths:
        return False
    if re.fullmatch(r"[0-7]{3,4}", mode):
        return bool(int(mode[-1]) & 2)
    return any(re.fullmatch(r"[ugoa]*[oa][ugoa]*[+=][rwxXst]*w[rwxXst]*", part)
               for part in mode.split(","))


def step_commands(step):
    """Cache tokens only on this ephemeral parsed step, never globally."""
    if not any(word in step.run for word in ("curl", "wget", "chmod", "GIT_SSL_NO_VERIFY", "NODE_TLS_REJECT_UNAUTHORIZED")):
        return []
    cached = getattr(step, "_command_cache", None)
    if cached is None or cached[0] != step.run:
        cached = (step.run, list(commands(step.run)))
        step._command_cache = cached
    return cached[1]
