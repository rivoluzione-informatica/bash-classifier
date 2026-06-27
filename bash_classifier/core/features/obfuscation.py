"""Obfuscation features — separate *obfuscated malware* from *complex-but-honest* bash.

Why this module exists (draconian Taglio 4): the retrain sweeps all collapsed because
the model had no feature that distinguishes a long legitimate script (many commands,
functions, length — all HIGH) from an obfuscated payload (encoded blob + decode + eval).
Both look "complex" to the structural/vocab features, so reweighting never separated
them ([[retrain-balance-lesson]]). These features fire on *how* code hides intent, not
on how much code there is: encoding density, decode-and-run, entropy, indirection.

Every value is bounded and length-normalized so it means the same on a one-liner and a
500-line script. Append-only: registered behind get_structural_features(
include_obfuscation=True) so the frozen deployed vectors are untouched.
"""
from __future__ import annotations

import re

from bash_classifier.core.features.entropy import calculate_entropy

OBFUSCATION_NAMES = [
    "obf_base64_density",          # chars inside long base64-ish runs / total
    "obf_hex_escape_density",      # \xNN escape coverage / total
    "obf_eval_of_subst",           # eval/sh -c/bash -c applied to a substitution|decode
    "obf_decode_pipe",             # base64 -d / xxd -r / uudecode / gunzip in a pipeline
    "obf_high_entropy_token_ratio",  # fraction of long, high-entropy tokens
    "obf_quote_fragmentation",     # split-word quoting like c''url, e\\x76al
    "obf_nonprintable_ratio",      # control/non-ascii byte ratio
    "obf_ifs_indirection",         # ${IFS}, $IFS, ${!var} indirection tricks
    "obf_net_to_interp",           # curl/wget ... | bash/sh (fetch-and-run)
    "obf_char_escape_density",     # printf '\\xNN' / $'\\xNN' coverage
]
N_OBFUSCATION = len(OBFUSCATION_NAMES)

_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX_ESC = re.compile(r"\\x[0-9a-fA-F]{2}")
_EVAL_SUBST = re.compile(
    r"""(?:\beval\b|\b(?:ba)?sh\s+-c|\bsource\b)        # an exec-of-string construct
        [^\n]{0,80}?                                     # ...shortly followed by...
        (?:\$\(|`|\$\{|base64\s+-{1,2}d|xxd\s+-r|\|\s*(?:ba)?sh)  # a substitution/decode""",
    re.VERBOSE,
)
_DECODE_PIPE = re.compile(
    r"(?:base64\s+-{1,2}d(?:ecode)?|xxd\s+-r|uudecode|openssl\s+enc[^\n|]*-d|gunzip|zcat|"
    r"\btr\b[^\n|]*\[)[^\n]*?\|\s*(?:ba)?sh|"
    r"(?:ba)?sh[^\n]*?\|\s*(?:base64\s+-{1,2}d|xxd\s+-r)")
_QUOTE_FRAG = re.compile(r"[A-Za-z]['\"]{2}[A-Za-z]|[A-Za-z]\\x[0-9a-fA-F]{2}")
_IFS = re.compile(r"\$\{?IFS\}?|\$\{!\w+\}|\bIFS=")
_NET_INTERP = re.compile(
    r"(?:curl|wget|fetch)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.IGNORECASE)
_CHAR_ESC = re.compile(r"(?:printf|echo\s+-e)[^\n]*?(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})|"
                       r"\$'(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3})")
_TOKEN = re.compile(r"\S+")


def _density(matches_chars: int, total: int) -> float:
    return matches_chars / total if total else 0.0


def obfuscation_features(content: str) -> list[float]:
    """The 10-dim obfuscation vector (order == OBFUSCATION_NAMES). All bounded."""
    if not content:
        return [0.0] * N_OBFUSCATION
    n = len(content)

    b64_chars = sum(len(m.group()) for m in _B64_RUN.finditer(content))
    hex_chars = sum(4 for _ in _HEX_ESC.finditer(content))  # each \xNN ~ 4 source chars
    char_esc_chars = sum(len(m.group()) for m in _CHAR_ESC.finditer(content))

    tokens = _TOKEN.findall(content)
    long_toks = [t for t in tokens if len(t) >= 20]
    high_entropy = sum(1 for t in long_toks if calculate_entropy(t) >= 4.0)
    tok_ratio = high_entropy / len(tokens) if tokens else 0.0

    nonprint = sum(1 for ch in content if ord(ch) < 9 or (13 < ord(ch) < 32) or ord(ch) > 126)

    return [
        _density(b64_chars, n),
        _density(hex_chars, n),
        1.0 if _EVAL_SUBST.search(content) else 0.0,
        1.0 if _DECODE_PIPE.search(content) else 0.0,
        float(tok_ratio),
        min(1.0, len(_QUOTE_FRAG.findall(content)) / 10.0),
        _density(nonprint, n),
        min(1.0, len(_IFS.findall(content)) / 5.0),
        1.0 if _NET_INTERP.search(content) else 0.0,
        _density(char_esc_chars, n),
    ]
