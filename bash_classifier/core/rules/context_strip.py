"""Strip non-executing contexts (strings / comments / heredoc bodies).

Used by the critical short-circuit pass so that a dangerous pattern that only
appears inside documentation, a usage string, or a *non-executed* heredoc body
does NOT trigger a hard unsafe verdict. The ML model still sees those contexts
via the danger_in_{string,comment,heredoc} structural features.

Context-aware heredocs (the one subtlety): a heredoc fed to an interpreter
(`bash <<EOF`, `python - <<PY`, `eval <<EOF`, …) is an *execution vector*, not
documentation — blanking its body would let an attacker hide a payload that
actually runs (`bash <<'EOF'\ncurl … | bash\nEOF`) past every rule. So those
bodies are KEPT. Heredocs consumed by cat/tee/write-to-file stay blanked: they
are docs, or stage a file whose later execution the rules can't link anyway.
"""
import re

_HEREDOC_RE = re.compile(
    r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1[^\n]*\n.*?\n\s*\2\s*(?:\n|$)",
    flags=re.DOTALL,
)
_SQUOTE_RE   = re.compile(r"'[^'\n]*'")
_DQUOTE_RE   = re.compile(r'"[^"\n]*"')
_LINE_CMT_RE = re.compile(r"^\s*#.*$", re.MULTILINE)
_TAIL_CMT_RE = re.compile(r"(?<=\s)#[^\n]*")

# Interpreters that execute a heredoc body fed on stdin. Matched broadly against
# the command introducing the heredoc — over-keeping a benign interpreter
# heredoc is precision-neutral (the rules only fire on genuinely dangerous
# content), whereas under-keeping reopens the bypass.
_HEREDOC_INTERP_RE = re.compile(
    r"\b(?:bash|sh|zsh|ksh|dash|ash|python[23]?|perl|ruby|php|node|lua|eval|source)\b"
)


def _heredoc_executable(prefix: str) -> bool:
    """True if the command introducing a heredoc (the text on its line up to the
    `<<`) is an interpreter, i.e. the body is executed rather than documented."""
    last_cmd = re.split(r"[;&|`()\n]", prefix)[-1]  # last simple-command on the line
    return bool(_HEREDOC_INTERP_RE.search(last_cmd))


def _strip_heredocs(content: str) -> str:
    def repl(m: "re.Match[str]") -> str:
        line_start = content.rfind("\n", 0, m.start()) + 1
        if _heredoc_executable(content[line_start:m.start()]):
            return m.group(0)   # executed body — rules must see it
        return "\n"             # doc / file-staging body — blank it
    return _HEREDOC_RE.sub(repl, content)


# A literal string that is the code an interpreter runs (`eval '…'`,
# `bash -c '…'`, `python -c "…"`) is an execution vector, not data — keep it so
# the rules see the payload instead of a blanked `''`.
_EXEC_ARG_RE = re.compile(
    r"(?:\beval$)"
    r"|(?:\b(?:bash|sh|zsh|ksh|dash|ash|python[23]?|perl|ruby|php|node|lua)\b.*-[A-Za-z]*c[A-Za-z]*$)"
)


def _strip_quotes(content: str, quote_re: "re.Pattern[str]", blank: str) -> str:
    def repl(m: "re.Match[str]") -> str:
        line_start = content.rfind("\n", 0, m.start()) + 1
        seg = re.split(r"[;&|`()]", content[line_start:m.start()])[-1].rstrip()
        if _EXEC_ARG_RE.search(seg):
            return m.group(0)   # interpreter's code argument — rules must see it
        return blank
    return quote_re.sub(repl, content)


def strip_safe_contexts(content: str) -> str:
    """Return `content` with non-executing contexts replaced by empty markers.

    Stripping (not deletion) preserves line geometry so any regex that uses
    lookbehind / line-start anchors still works as expected on the result.
    """
    out = _strip_heredocs(content)
    out = _strip_quotes(out, _SQUOTE_RE, "''")
    out = _strip_quotes(out, _DQUOTE_RE, '""')
    out = _LINE_CMT_RE.sub("", out)
    out = _TAIL_CMT_RE.sub("", out)
    return out
