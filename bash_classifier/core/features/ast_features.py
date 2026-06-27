"""AST structural features via bashlex (experimental, append-only).

The model's mislabels are lexical n-gram shortcuts (token presence ⇒ verdict),
blind to *structure*. An AST sees manner regardless of whitespace/quote/${IFS}
tricks: a pipeline whose terminal command is an interpreter (curl … | bash),
command substitution feeding a command, obfuscated command names (e$@cho),
redirections, loops.

All features degrade safely: if bashlex can't parse (it is strict and fails on
many real-world scripts), `ast_parse_ok` is 0 and the rest are 0 — the model
falls back to the lexical/structural signal. Additive feature, never a gate.
"""
from __future__ import annotations

INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "ksh", "dash", "ash",
    "python", "python2", "python3", "perl", "ruby", "php", "node", "lua",
    "eval", "exec", "source", ".",
})

AST_NAMES = [
    "ast_parse_ok", "ast_n_commands", "ast_n_pipelines", "ast_max_pipeline_len",
    "ast_pipe_to_interpreter", "ast_n_redirects", "ast_n_cmdsubst",
    "ast_n_procsubst", "ast_param_in_cmdname", "ast_has_loop",
]
_N = len(AST_NAMES)
_MAX_LEN = 20000   # bashlex is O(n) but pathological on huge inputs; cap


def _children(node):
    return (getattr(node, "parts", None) or []) + (getattr(node, "list", None) or [])


def _first_word_node(cmd):
    for p in getattr(cmd, "parts", []) or []:
        if p.kind == "word":
            return p
    return None


def _word_text(node):
    return getattr(node, "word", "") or ""


def ast_features(content: str) -> list[float]:
    try:
        import bashlex
        trees = bashlex.parse(content[:_MAX_LEN])
    except Exception:
        return [0.0] * _N   # parse_ok=0 + zeros

    n_cmd = n_pipe = n_redir = n_cmdsub = n_procsub = 0
    max_pipe_len = 0
    pipe_to_interp = 0
    param_in_name = 0
    has_loop = 0

    stack = list(trees)
    while stack:
        node = stack.pop()
        k = node.kind
        if k == "command":
            n_cmd += 1
            w = _first_word_node(node)
            if w is not None and any(getattr(p, "kind", "") in
                                     ("parameter", "commandsubstitution", "tilde")
                                     for p in (getattr(w, "parts", []) or [])):
                param_in_name = 1
        elif k == "pipeline":
            n_pipe += 1
            cmds = [p for p in node.parts if p.kind == "command"]
            max_pipe_len = max(max_pipe_len, len(cmds))
            if cmds:
                last = _first_word_node(cmds[-1])
                if last is not None and _word_text(last).split("/")[-1] in INTERPRETERS:
                    pipe_to_interp = 1
        elif k == "redirect":
            n_redir += 1
        elif k == "commandsubstitution":
            n_cmdsub += 1
        elif k == "processsubstitution":
            n_procsub += 1
        elif k in ("for", "while", "until", "compound"):
            has_loop = 1
        stack.extend(_children(node))

    return [
        1.0, float(n_cmd), float(n_pipe), float(max_pipe_len),
        float(pipe_to_interp), float(n_redir), float(n_cmdsub),
        float(n_procsub), float(param_in_name), float(has_loop),
    ]
