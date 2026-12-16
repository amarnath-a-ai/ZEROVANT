"""Conservative event reachability for a bounded subset of GitHub job guards."""

import re

_TOKEN = re.compile(r"'(?:[^']|'')*'|\"[^\"]*\"|&&|\|\||[()\[\]]|[^'\x22()\[\]&|]+")
_EVENT_TEST = re.compile(r"github\.event_name\s*(==|!=)\s*(['\"])([a-z_]+)\2", re.I)
_TAG_TEST = re.compile(r"startsWith\s*\(\s*github\.ref\s*,\s*(['\"])refs/tags/\1\s*\)", re.I)
_BRANCH_ONLY_EVENTS = {
    "pull_request", "pull_request_target", "issue_comment", "issues",
    "pull_request_review_comment", "discussion_comment",
}


def _excluded(tokens, event):
    # Only split on top-level operators. Contents of literals and function
    # arguments cannot contribute a proof about the surrounding condition.
    stack = []
    first_close = None
    ors, ands = [], []
    for index, token in enumerate(tokens):
        if token in {"(", "["}:
            stack.append(token)
        elif token in {")", "]"}:
            if not stack or stack.pop() != ({")": "(", "]": "["}[token]):
                return False
            if not stack and first_close is None:
                first_close = index
        elif not stack:
            if token == "||":
                ors.append(index)
            elif token == "&&":
                ands.append(index)
    if stack:
        return False
    if ors or ands:
        splits = ors or ands
        parts = [tokens[left+1:right] for left, right in zip(
            [-1, *splits], [*splits, len(tokens)], strict=True
        )]
        if any(not "".join(part).strip() for part in parts):
            return False
        proofs = (_excluded(part, event) for part in parts)
        return all(proofs) if ors else any(proofs)
    if tokens and tokens[0] == "(" and first_close == len(tokens) - 1:
        return _excluded(tokens[1:-1], event)
    atom = "".join(tokens).strip()
    test = _EVENT_TEST.fullmatch(atom)
    if test:
        matches = event.casefold() == test[3].casefold()
        return not matches if test[1] == "==" else matches
    return atom.casefold() == "false" or bool(
        event in _BRANCH_ONLY_EVENTS and _TAG_TEST.fullmatch(atom)
    )


def event_excluded(condition: str, event: str) -> bool:
    """Prove that a guard excludes an event. Unknown expressions stay reachable."""
    source = condition.strip()
    if len(source) > 2048:
        return False
    if source.startswith("${{") and source.endswith("}}"):
        source = source[3:-2].strip()
    if not source:
        return False
    tokens = [match[0] for match in _TOKEN.finditer(source)]
    if len(tokens) > 128 or "".join(tokens) != source:
        return False
    return _excluded([token for token in tokens if token.strip()], event)
