"""Per-script structural counts.

Every helper here is pure: takes a script string, returns a single number.
Used by `get_structural_features` to populate the 7 "structural depth"
features plus a few micro-indicators.
"""
import re

_VAR_ASSIGN_RE  = re.compile(r"\b[A-Za-z_]\w*=(?=[^=])")
_FUNC_DEF_RE    = re.compile(r"(?:^|\n)\s*[a-zA-Z_]\w*\s*\(\)\s*\{")
_REDIR_RE       = re.compile(r"(?:^|;|&|\|)\s*[12]?>\s*[>&]?|(?:^|;|&|\|)\s*<?<")
_STR_SQ_RE      = re.compile(r"'[^']*'")
_STR_DQ_RE      = re.compile(r'"[^"]*"')
_CMD_FIRST_TOK  = re.compile(r"\s*(\S+)")
_SHEBANG_RE     = re.compile(r"^#!\s*/(bin/(ba|z|k)?sh|usr/bin/env\s+(ba|z|k)?sh)\b")

BASH_KEYWORDS = frozenset({
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done",
    "case", "esac", "in", "select", "function", "return", "break", "continue",
    "declare", "local", "export", "readonly", "typeset", "unset", "let", "source",
    "trap", "exec", "exit", "shift", "eval",
})

EXEC_KEYWORDS = ("eval", "base64", "exec", "sh", "bash", "perl", "python")


# --- counts -----------------------------------------------------------------
def count_commands(content: str) -> int:
    """Unique command-like tokens (first word per pipe/semicolon segment)."""
    cmds: set[str] = set()
    for line in content.split("\n"):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        for part in re.split(r"[;&|]", s):
            m = _CMD_FIRST_TOK.match(part)
            if m:
                tok = m.group(1).strip()
                if tok and tok not in ("||", "&&"):
                    cmds.add(tok)
    return len(cmds)


def count_pipes(content: str) -> int:
    """Real `|` pipes, excluding `||` (which contains two `|`s)."""
    return content.count("|") - 2 * content.count("||")


def count_variables(content: str) -> int:
    """`name=value` assignments at a word boundary; case-insensitive."""
    return len(_VAR_ASSIGN_RE.findall(content))


def count_functions(content: str) -> int:
    return len(_FUNC_DEF_RE.findall(content))


def count_redirections(content: str) -> int:
    return len(_REDIR_RE.findall(content))


def count_string_literals(content: str) -> int:
    return len(_STR_SQ_RE.findall(content)) + len(_STR_DQ_RE.findall(content))


def comment_ratio(content: str) -> float:
    lines = content.split("\n")
    if not lines:
        return 0.0
    comments = sum(1 for line in lines if line.strip().startswith("#"))
    return comments / len(lines)


def keyword_density(content: str) -> float:
    words = re.findall(r"\b[a-zA-Z_]\w*\b", content)
    hits = sum(1 for w in words if w in BASH_KEYWORDS)
    return hits / max(1, len(words))


# --- micro-indicators -------------------------------------------------------
def exec_keyword_total(content: str) -> int:
    """Sum of `content.count(kw)` over every EXEC_KEYWORDS entry."""
    return sum(content.count(kw) for kw in EXEC_KEYWORDS)


def parameter_substring_expansions(content: str) -> int:
    """`${VAR:N:M}` count — sliced parameter expansion is rare and a
    common obfuscation primitive."""
    return len(re.findall(r"\$\{[A-Z_]+:[0-9]+:[0-9]+\}", content))


def command_substitutions(content: str) -> int:
    """`$(...)` + backtick count — both forms count equally."""
    return content.count("$(") + content.count("`")


# --- shebang ----------------------------------------------------------------
def shebang_type(content: str) -> float:
    """0 no shebang · 1 /bin/sh · 2 /bin/bash · 3 /usr/bin/env · (4 reserved)."""
    m = _SHEBANG_RE.match(content)
    if not m:
        return 0.0
    full = m.group(0)
    if "env" in full:
        return 3.0
    if "/bin/sh" in full or "/bin/ksh" in full or "/bin/zsh" in full:
        return 1.0
    return 2.0


def special_char_ratio(content: str) -> float:
    length = len(content)
    if length == 0:
        return 0.0
    return sum(1 for c in content if not c.isalnum()) / length
