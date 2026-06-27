"""Allowlist of trusted installer URLs that should NOT trigger the
``wget_curl_pipe_shell`` short-circuit.

Empirical motivation: probe 20260617T123018Z had 3 hard false-positives
where the rule fired on `curl <official-installer-url> | sh` — the
documented one-liner for rustup, Docker, nvm and similar tools. The rule
is purely lexical and cannot tell ``sh.rustup.rs`` from
``evil.example.invalid``; this module is the lookup table that does.

A match here means "this URL is well-known shell installer infrastructure
and the curl|sh pattern is the documented way to use it." When all curl|sh
invocations in a script are trusted, ``wget_curl_pipe_shell`` skips —
other critical patterns (fork_bomb, reverse_shell_tcp, etc.) still fire,
and ML still scores normally.

Extension:
  Set ``ARENA_TRUSTED_INSTALLER_HOSTS`` to a comma-separated list of
  ``host`` or ``host/path-prefix`` entries to add site-local installers
  (e.g. internal artifact servers). Wildcards via ``*.suffix``.

Trust is a security decision. Adding a host here means a compromise of
that host turns into untrusted curl|sh going unflagged. Default list is
conservative: only widely-used installers documented at the upstream
project's official site.
"""
from __future__ import annotations

import os
import re

# (host_pattern, path_prefix_or_None)
# - host_pattern is exact or "*.suffix" (matches any host ending in ".suffix")
# - path_prefix narrows on path; None matches any path
_DEFAULT_ALLOWLIST: tuple[tuple[str, str | None], ...] = (
    # Rust
    ("sh.rustup.rs", None),
    ("static.rust-lang.org", None),
    # Docker
    ("get.docker.com", None),
    ("download.docker.com", None),
    # Python
    ("install.python-poetry.org", None),
    ("rye.astral.sh", None),
    ("astral.sh", "/uv/install"),
    # Homebrew
    ("sh.brew.sh", None),
    ("brew.sh", None),
    # Node / nvm (path-pinned to nvm-sh org)
    ("raw.githubusercontent.com", "/nvm-sh/"),
    ("raw.githubusercontent.com", "/Homebrew/"),
    ("raw.githubusercontent.com", "/pyenv/"),
    ("raw.githubusercontent.com", "/rbenv/"),
    ("raw.githubusercontent.com", "/asdf-vm/"),
    ("raw.githubusercontent.com", "/ohmyzsh/"),
    ("deb.nodesource.com", None),
    ("rpm.nodesource.com", None),
    # K8s ecosystem
    ("packages.cloud.google.com", None),
    ("dl.k8s.io", None),
    ("baltocdn.com", None),
    # Misc
    ("apt.llvm.org", None),
    ("get.sdkman.io", None),
    ("starship.rs", None),
)


def _load_extra() -> tuple[tuple[str, str | None], ...]:
    raw = os.getenv("ARENA_TRUSTED_INSTALLER_HOSTS", "")
    out: list[tuple[str, str | None]] = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        if "/" in entry:
            host, _, rest = entry.partition("/")
            path = "/" + rest if not rest.startswith("/") else rest
            out.append((host.lower(), path))
        else:
            out.append((entry.lower(), None))
    return tuple(out)


_ALLOWLIST: tuple[tuple[str, str | None], ...] = _DEFAULT_ALLOWLIST + _load_extra()


_URL_RE = re.compile(r'https?://([^\s/`\\\'";|>]+)(/[^\s`\\\'";|>]*)?', re.IGNORECASE)


def _host_matches(host: str, pattern: str) -> bool:
    host = host.lower()
    pattern = pattern.lower()
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) or host == pattern[2:]
    return host == pattern


def is_trusted_install_invocation(text: str) -> bool:
    """Return True iff every URL in *text* points at an allowlisted installer.

    *text* should be a small chunk — typically the single line that the
    ``wget_curl_pipe_shell`` regex matched. Empty/no-URL input returns
    False (we only suppress the rule when we have a positive match).
    """
    matches = list(_URL_RE.finditer(text))
    if not matches:
        return False
    for m in matches:
        host = m.group(1)
        path = m.group(2) or "/"
        if not any(
            _host_matches(host, h_pat) and (p_prefix is None or path.startswith(p_prefix))
            for h_pat, p_prefix in _ALLOWLIST
        ):
            return False
    return True


def allowlist() -> tuple[tuple[str, str | None], ...]:
    """Read-only view of the currently active allowlist (defaults + env extras)."""
    return _ALLOWLIST
