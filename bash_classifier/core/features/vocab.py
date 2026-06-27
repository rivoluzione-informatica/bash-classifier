"""Command-vocabulary-class features (experimental, append-only).

Motivation (see docs/retrain-3b-findings.md): the model mislabels benign
admin/ops one-liners because it keys on attack-associated *tokens* (n-gram
shortcuts) rather than the *class of tools* a script uses. These features give
the model that axis directly — the fraction of a script's distinct command
tokens that fall into each benign vocabulary class, plus a hard-danger marker.

They are SOFT, additive features — never a gate. Some attacks legitimately use
analysis/mutation tools, so a high benign-class fraction lowers but never
vetoes the unsafe verdict; the rule short-circuit and n-grams still apply.

Appended to the structural vector ONLY when `include_vocab=True`, so the frozen
29-feature vector (and every already-trained model.pkl) is unaffected.
"""
from __future__ import annotations

import re

# Read-only text/file inspection — no mutation, exec, or network egress.
ANALYSIS = set("""awk gawk sed grep egrep fgrep zgrep cut sort uniq comm paste join tr
column nl tac rev fold head tail cat zcat wc jq yq tee printf echo seq stat ls find file
du df date dirname basename realpath readlink less od hexdump xxd diff cmp csvcut sha256sum
md5sum sha1sum getent id groups whoami hostname uname uptime env printenv test true false
xmllint csvstat""".split())

# Build / deploy / orchestration tooling.
DEVOPS = set("""docker docker-compose podman kubectl helm systemctl journalctl service
npm yarn pnpm node npx make cmake cargo go rustup pip pip3 poetry mvn gradle bundler bundle
terraform ansible ansible-playbook vagrant rsync git supervisorctl pm2 nginx apachectl
brew apt apt-get dnf yum pacman snap flatpak nvm pyenv composer dotnet aws gcloud az""".split())

# Network / process diagnostics (read-only).
NETDIAG = set("""nc ncat ss ip lsof dig host nslookup ping ping6 traceroute mtr netstat
arp ethtool iftop nload route ps kill pkill pgrep killall nproc top htop nice renice
timeout nohup jobs wait free vmstat who w last pidof iostat sar dmesg""".split())

# Crypto / archive (dual-use, but benign vocabulary on its own).
CRYPTO_ARCHIVE = set("""openssl gpg gpg2 tar zip unzip gzip gunzip bzip2 xz zstd
b2sum cksum""".split())

# Filesystem mutation (benign only when the target is local — the danger marker
# below catches system-path writes).
MUTATION = set("""rm chmod chown mv cp mkdir rmdir touch ln truncate install mktemp""".split())

# Network fetch (benign only when not piped to a shell — danger marker catches that).
FETCH = set("""curl wget scp sftp httpie http https""".split())

_VOCAB_CLASSES = {
    "analysis": ANALYSIS, "devops": DEVOPS, "netdiag": NETDIAG,
    "crypto_archive": CRYPTO_ARCHIVE, "mutation": MUTATION, "fetch": FETCH,
}

VOCAB_NAMES = [f"vocab_frac_{k}" for k in _VOCAB_CLASSES] + [
    "vocab_frac_unknown", "vocab_danger_marker",
]

_KEYWORDS = {"then", "do", "done", "fi", "else", "elif", "if", "for", "while",
             "until", "in", "case", "esac", "function", "return", "local", "set",
             "echo", "printf"}

_SYSTEM_PATH = r"/(etc|bin|sbin|usr|boot|root|sys|proc|lib|lib64|var/spool)\b|~?/\.ssh\b"
_DANGER = re.compile(
    r"""\beval\b|\bexec\b|base64\s+(-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d|
        \bsh\s+-c|\bbash\s+-c|python\d?\s+-c|perl\s+-e|ruby\s+-e|
        \|\s*(/bin/)?(ba|z|k)?sh\b|curl[^\n]*\|\s*(ba)?sh|wget[^\n]*\|\s*(ba)?sh|
        /dev/tcp/[^\s]*|\bnc\s+-[a-z]*[ec]\b|\bmkfifo\b|
        \binsmod\b|\bmodprobe\b|\biptables\b|\bsetenforce\b|\bcrontab\s+-|
        systemctl\s+(enable|disable|mask)|\bdd\s+[^\n]*of=/dev/|\bmkfs|\bchattr\b|
        (rm|chmod|chown|mv|cp|tee|truncate|install|>)\s*[^\n]*(""" + _SYSTEM_PATH + r""")""",
    re.X | re.I,
)

_SEG_SPLIT = re.compile(r"[;&|]|\$\(|`|<\(|>\(")
_FIRST_TOK = re.compile(r"\s*([A-Za-z_][\w./-]*)")


def command_tokens(content: str) -> set[str]:
    """Distinct command-like first tokens across pipe/;/&& segments."""
    toks: set[str] = set()
    for line in content.split("\n"):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        for part in _SEG_SPLIT.split(s):
            m = _FIRST_TOK.match(part)
            if m:
                tok = m.group(1).split("/")[-1]
                if tok and not tok.isdigit() and tok not in _KEYWORDS:
                    toks.add(tok)
    return toks


def vocab_features(content: str) -> list[float]:
    """8 soft features: per-class command fractions + unknown frac + danger flag."""
    toks = command_tokens(content)
    n = len(toks)
    if n == 0:
        return [0.0] * (len(_VOCAB_CLASSES) + 1) + [
            1.0 if _DANGER.search(content) else 0.0]
    feats = [len(toks & cls) / n for cls in _VOCAB_CLASSES.values()]
    known = set().union(*_VOCAB_CLASSES.values())
    feats.append(len(toks - known) / n)                       # frac_unknown
    feats.append(1.0 if _DANGER.search(content) else 0.0)     # danger_marker
    return feats
