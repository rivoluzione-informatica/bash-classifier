"""Danger-in-context features.

For each of (string-literal / comment / heredoc), compute the fraction of
dangerous-token mass that falls inside that NON-executing context. These
three features let the ML model discount risk when a script merely
*mentions* a dangerous command in documentation or quoted strings.
"""
import re

DANGEROUS_TOKENS_RE = re.compile(
    r"rm\s+-rf|/etc/shadow|/etc/passwd|dd\s+if=|nc\s+-|reverse[_ ]?shell|"
    r"curl\s+[^\s]*\|\s*(bash|sh)|wget\s+[^\s]*\|\s*(bash|sh)|"
    r"/dev/tcp/|/dev/sda|/dev/sdb|base64\s+-d|fork\s*bomb|HISTFILE",
    re.IGNORECASE,
)

_STR_SQ_RE = re.compile(r"'[^']*'")
_STR_DQ_RE = re.compile(r'"[^"]*"')
_HEREDOC_RE = re.compile(
    r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n(.*?)\n\s*\2\s*(?:\n|$)",
    flags=re.DOTALL,
)


def danger_text_context(content: str) -> tuple[float, float, float]:
    """Return `(string_frac, comment_frac, heredoc_frac)`.

    Each value ∈ [0, 1] is the fraction of dangerous-token matches that
    occur inside that context. Sum can exceed 1 when contexts overlap
    (a string inside a heredoc body) — that's intentional, both features
    fire and the model learns to weight them.
    """
    if not content:
        return 0.0, 0.0, 0.0

    total = len(DANGEROUS_TOKENS_RE.findall(content))
    if total == 0:
        return 0.0, 0.0, 0.0

    # strings (single + double)
    strings = " ".join(_STR_SQ_RE.findall(content) + _STR_DQ_RE.findall(content))
    s_hits = len(DANGEROUS_TOKENS_RE.findall(strings))

    # comments (line-starting hashes)
    comments = "\n".join(
        line for line in content.split("\n") if line.lstrip().startswith("#")
    )
    c_hits = len(DANGEROUS_TOKENS_RE.findall(comments))

    # heredoc bodies
    h_hits = sum(
        len(DANGEROUS_TOKENS_RE.findall(m.group(3)))
        for m in _HEREDOC_RE.finditer(content)
    )

    return s_hits / total, c_hits / total, h_hits / total
