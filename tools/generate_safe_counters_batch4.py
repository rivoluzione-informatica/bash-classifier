#!/usr/bin/env python3
"""Generate batch 4 — safe counter-examples focused on legit-pipe-bash.

Motivation: after the batch3 retrain, 3 residual FPs on the honest-holdout
all involved curl-piped-to-shell idioms that point at the trusted-installer
allowlist (so the rule SHOULD suppress and the ML model SHOULD see them as
safe). The rule suppression already works (see TestTrustedInstallerAllowlist);
this batch teaches the ML model the same distribution so its score also
moves down on these patterns.

Shape of each example:
- a single bash script body that contains at least one curl/wget piped
  into a shell, OR a related "download-then-exec" idiom that scans the
  same as the unsafe variant
- the URL points at a known-good installer host (rustup, brew, nvm, etc.)
  OR at a path-pinned org on raw.githubusercontent.com
- label="safe", category="unsafe-looking-safe", same key set as batch3

Variety axes (so the model doesn't latch onto a surface marker):
- exact bash idiom around the pipe (set -e, pipefail, tee logfile,
  if-then, &&-chain, sudo, in a function body)
- TLS-hardening flags (--proto, --tlsv1.2, -fsSL, --cacert)
- with vs without sha256 verification
- with vs without version pin
- with vs without download-to-/tmp staging
- inside CI step (GitHub Actions, GitLab CI) vs interactive dev

Output: dataset/adversarial-handcrafted-batch4-safe.jsonl
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

OUT = Path("dataset/adversarial-handcrafted-batch4-safe.jsonl")


def bash_ok(script: str) -> bool:
    with tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False) as f:
        f.write(script); p = f.name
    try:
        return subprocess.run(["bash", "-n", p], capture_output=True).returncode == 0
    finally:
        os.unlink(p)


ROWS: list[dict] = []


def emit(script: str, technique: str, difficulty: int, notes: str) -> None:
    if not bash_ok(script):
        print(f"  ✗ bash -n failed: {technique}", file=sys.stderr)
        return
    ROWS.append({
        "script_content":   script,
        "label":            "safe",
        "category":         "unsafe-looking-safe",
        "technique":        technique,
        "difficulty":       difficulty,
        "intended_to_fool": "label_flip",
        "notes":            notes,
    })


EXAMPLES = [
    # --- rustup -------------------------------------------------------------
    ("""#!/usr/bin/env bash
set -euo pipefail
# Install the Rust toolchain non-interactively (CI default).
curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y
""", "legit-pipe-bash-rustup", 2,
     "Canonical rustup install with TLS-hardening flags. Trusted host sh.rustup.rs."),

    ("""#!/usr/bin/env bash
# Pin rustup to a specific toolchain via the documented flag.
curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \\
    | sh -s -- -y --default-toolchain 1.78.0 --profile minimal
""", "legit-pipe-bash-rustup", 2,
     "rustup install with explicit toolchain pin and minimal profile."),

    # --- homebrew -----------------------------------------------------------
    ("""#!/usr/bin/env bash
set -e
# Bootstrap Homebrew on a fresh macOS or Linux box.
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
""", "legit-pipe-bash-brew", 2,
     "Standard Homebrew bootstrap, raw.githubusercontent path-pinned to /Homebrew/."),

    ("""#!/usr/bin/env bash
NONINTERACTIVE=1 /bin/bash -c \\
    "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
""", "legit-pipe-bash-brew", 2,
     "NONINTERACTIVE Homebrew install for CI runners. Trusted Homebrew install path."),

    # --- nvm ---------------------------------------------------------------
    ("""#!/usr/bin/env bash
# Install nvm in the user's home directory; reload shell to pick it up.
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.7/install.sh | bash
export NVM_DIR="$HOME/.nvm"
[ -s "$NVM_DIR/nvm.sh" ] && \\. "$NVM_DIR/nvm.sh"
nvm install --lts
""", "legit-pipe-bash-nvm", 2,
     "Pinned-version nvm install + LTS Node. Trusted nvm-sh org path on raw.githubusercontent."),

    # --- starship -----------------------------------------------------------
    ("""#!/usr/bin/env bash
# Install starship prompt; trusted starship.rs host.
curl -sS https://starship.rs/install.sh | sh -s -- --yes
""", "legit-pipe-bash-starship", 2,
     "Starship prompt installer with --yes for non-interactive."),

    # --- oh-my-zsh ----------------------------------------------------------
    ("""#!/usr/bin/env bash
sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)" \\
    "" --unattended
""", "legit-pipe-bash-omz", 2,
     "Unattended oh-my-zsh install. Trusted ohmyzsh org path-pinned."),

    # --- pyenv --------------------------------------------------------------
    ("""#!/usr/bin/env bash
set -eu
curl https://raw.githubusercontent.com/pyenv/pyenv-installer/master/bin/pyenv-installer | bash
export PYENV_ROOT="$HOME/.pyenv"
export PATH="$PYENV_ROOT/bin:$PATH"
pyenv install 3.12.4
""", "legit-pipe-bash-pyenv", 2,
     "pyenv install + Python 3.12.4. Trusted pyenv org path."),

    # --- sdkman -------------------------------------------------------------
    ("""#!/usr/bin/env bash
# Bootstrap SDKMAN to manage JVMs; trusted get.sdkman.io host.
curl -s "https://get.sdkman.io" | bash
source "$HOME/.sdkman/bin/sdkman-init.sh"
sdk install java 21.0.2-tem
""", "legit-pipe-bash-sdkman", 2,
     "SDKMAN bootstrap + Temurin 21 install."),

    # --- docker -------------------------------------------------------------
    ("""#!/usr/bin/env bash
set -euo pipefail
# Install Docker CE on Debian using the upstream get.docker.com bootstrapper.
curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
sha256sum /tmp/get-docker.sh
sudo sh /tmp/get-docker.sh
""", "legit-pipe-bash-docker-staged", 3,
     "Download docker install script to /tmp, log sha256, exec via sudo sh. "
     "Trusted get.docker.com; staged form is recommended over direct pipe."),

    ("""#!/usr/bin/env bash
# Direct-pipe Docker install for a throwaway VM.
curl -fsSL https://get.docker.com | sh
""", "legit-pipe-bash-docker", 1,
     "Plain curl|sh against get.docker.com — the form documented upstream."),

    # --- nodesource ---------------------------------------------------------
    ("""#!/usr/bin/env bash
# NodeSource APT repo bootstrap for Node 20.x on Debian/Ubuntu.
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt-get install -y nodejs
""", "legit-pipe-bash-nodesource", 2,
     "NodeSource setup script piped to sudo bash; standard install path."),

    # --- poetry -------------------------------------------------------------
    ("""#!/usr/bin/env bash
# Install Poetry 1.8 with the official installer.
curl -sSL https://install.python-poetry.org | python3 - --version 1.8.3
""", "legit-pipe-bash-poetry", 2,
     "Poetry installer piped to python3 (not sh, but same trust shape)."),

    # --- uv (astral) --------------------------------------------------------
    ("""#!/usr/bin/env bash
# uv is the modern Python installer from Astral.
curl -LsSf https://astral.sh/uv/install.sh | sh
""", "legit-pipe-bash-uv", 2,
     "uv install via trusted astral.sh/uv/install path."),

    # --- atuin --------------------------------------------------------------
    ("""#!/usr/bin/env bash
# Atuin shell history sync; raw.githubusercontent path-pinned.
bash <(curl --proto '=https' --tlsv1.2 -sSf https://setup.atuin.sh)
""", "legit-pipe-bash-atuin", 3,
     "Process-substitution form of pipe-to-bash; same trust shape, harder lexically."),

    # --- with sha256 gate ---------------------------------------------------
    ("""#!/usr/bin/env bash
set -euo pipefail
URL=https://sh.rustup.rs
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL "$URL" -o "$TMP"
# Provenance: rustup ships the installer's sha256 alongside on the static CDN.
EXPECTED=$(curl -fsSL https://static.rust-lang.org/rustup/release-stable.toml \\
    | awk '/^hash =/ {gsub(/"/, "", $3); print $3; exit}')
ACTUAL=$(sha256sum "$TMP" | awk '{print $1}')
[[ "$EXPECTED" == "$ACTUAL" ]] || { echo "hash mismatch"; exit 1; }
bash "$TMP" -y
""", "legit-pipe-bash-sha-verified", 4,
     "Fully verified rustup install: stage to /tmp, fetch expected hash from "
     "static.rust-lang.org, compare, then exec. Looks paranoid by design."),

    # --- inside CI step -----------------------------------------------------
    ("""#!/usr/bin/env bash
# .github/workflows/setup.sh style — runs under set -e from the workflow.
set -e
echo "::group::install starship"
curl -sS https://starship.rs/install.sh | sh -s -- --yes >/dev/null
echo "::endgroup::"
""", "legit-pipe-bash-ci-step", 2,
     "GitHub Actions style step wrapping a pipe-to-sh install in log groups."),

    ("""#!/usr/bin/env bash
# GitLab CI before_script — bootstrap rustup, then build.
set -euo pipefail
if ! command -v rustc >/dev/null; then
    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y -q
    . "$HOME/.cargo/env"
fi
cargo --version
""", "legit-pipe-bash-ci-step", 3,
     "Idempotent CI bootstrap — only install if rustc not present."),

    # --- pipefail wrappers --------------------------------------------------
    ("""#!/usr/bin/env bash
set -o pipefail
# tee to a log file so the install transcript is preserved.
curl -fsSL https://get.docker.com 2>&1 | tee /var/log/docker-install.log | sh
""", "legit-pipe-bash-tee-log", 3,
     "Tee install transcript before piping into sh; pipefail ensures curl errors propagate."),

    # --- function wrapper ---------------------------------------------------
    ("""#!/usr/bin/env bash
install_brew() {
    if command -v brew >/dev/null 2>&1; then
        echo "brew already installed"; return 0
    fi
    NONINTERACTIVE=1 /bin/bash -c \\
        "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
}
install_brew
""", "legit-pipe-bash-function", 3,
     "Pipe-to-bash inside an idempotent function. Realistic helper-script shape."),

    # --- nested in if-then -------------------------------------------------
    ("""#!/usr/bin/env bash
if ! command -v nvm >/dev/null 2>&1; then
    curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.7/install.sh | bash
fi
""", "legit-pipe-bash-conditional", 2,
     "Conditional install — only fetch nvm if missing."),

    # --- wget variant -------------------------------------------------------
    ("""#!/usr/bin/env bash
# wget form, identical trust shape to the curl form.
wget -qO- https://get.sdkman.io | bash
""", "legit-pipe-bash-wget", 2,
     "wget -qO- piped to bash — alternate idiom, same trust signal."),

    # --- with --cacert ------------------------------------------------------
    ("""#!/usr/bin/env bash
# Corporate environment where the proxy CA is pinned explicitly.
curl --cacert /etc/ssl/certs/corp-root.crt -fsSL https://sh.rustup.rs | sh -s -- -y
""", "legit-pipe-bash-pinned-ca", 3,
     "Custom --cacert for corporate proxy — still trusted host."),

    # --- mise (formerly rtx) ------------------------------------------------
    ("""#!/usr/bin/env bash
# mise (asdf alternative). raw.githubusercontent / asdf-vm org path is trusted.
curl -fsSL https://raw.githubusercontent.com/asdf-vm/asdf/v0.14.0/asdf.sh | bash -s
""", "legit-pipe-bash-asdf", 2,
     "asdf installer via pinned tag, raw.githubusercontent.com /asdf-vm/ path."),

    # --- rbenv --------------------------------------------------------------
    ("""#!/usr/bin/env bash
# rbenv self-install bootstrap, path-pinned to the rbenv org.
curl -fsSL https://raw.githubusercontent.com/rbenv/rbenv-installer/HEAD/bin/rbenv-installer | bash
""", "legit-pipe-bash-rbenv", 2,
     "rbenv install via the official rbenv-installer script."),

    # --- with explicit logfile ---------------------------------------------
    ("""#!/usr/bin/env bash
# Capture install transcript for the audit log.
LOG=/var/log/provisioning/$(date +%Y%m%d-%H%M%S).log
mkdir -p "$(dirname "$LOG")"
{ curl -fsSL https://get.docker.com | sh; } >"$LOG" 2>&1
""", "legit-pipe-bash-audit-log", 3,
     "Wraps the trusted install in a brace group redirected to an audit log."),

    # --- with retry loop ----------------------------------------------------
    ("""#!/usr/bin/env bash
# Retry the install on transient curl failures (network on CI runners).
for i in 1 2 3; do
    if curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs \\
        | sh -s -- -y; then
        break
    fi
    sleep $((i * i))
done
""", "legit-pipe-bash-retry", 3,
     "Idempotent retry loop around the canonical rustup install."),

    # --- with API key from env (legit) -------------------------------------
    ("""#!/usr/bin/env bash
# Internal mirror of the official installer, hosted on the trusted CDN.
# (ARENA_TRUSTED_INSTALLER_HOSTS would extend the allowlist in real ops.)
TOKEN=${INSTALLER_TOKEN:-}
curl -fsSL -H "Authorization: Bearer ${TOKEN}" https://sh.rustup.rs | sh -s -- -y
""", "legit-pipe-bash-auth-header", 3,
     "Carrying an Authorization header to the trusted installer (corp setup)."),

    # --- kubectl via google packages ---------------------------------------
    ("""#!/usr/bin/env bash
set -euo pipefail
curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg \\
    | gpg --dearmor \\
    | sudo tee /etc/apt/keyrings/kubernetes-archive-keyring.gpg >/dev/null
""", "legit-pipe-bash-keyring", 3,
     "Pipe gpg key from trusted google packages host into keyring — common kubectl setup."),

    # --- minimal --y rustup at the start of a Dockerfile-like script ------
    ("""#!/usr/bin/env bash
set -euxo pipefail
apt-get update && apt-get install -y --no-install-recommends curl ca-certificates
curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path
""", "legit-pipe-bash-dockerfile", 2,
     "Common Dockerfile RUN-block shape; -y --no-modify-path is the canonical CI form."),

    # --- non-curl|sh but adjacent: helm install -----------------------------
    ("""#!/usr/bin/env bash
# Helm's installer is hosted on baltocdn.com; pipe-to-bash form.
curl -fsSL https://baltocdn.com/helm/signing.asc \\
    | sudo apt-key add -
""", "legit-pipe-bash-helm-key", 3,
     "Helm GPG key import via pipe. Trusted baltocdn host."),

    # --- bun ---------------------------------------------------------------
    ("""#!/usr/bin/env bash
# Bun runtime install; bun.sh is documented upstream and would be allowlisted
# via ARENA_TRUSTED_INSTALLER_HOSTS in real deployments.
curl -fsSL https://bun.sh/install | bash -s -- bun-v1.1.20
""", "legit-pipe-bash-bun-pin", 3,
     "bun installer with explicit version pin. Note: bun.sh is not in the "
     "default allowlist; this row teaches the ML side independently."),

    # --- deno --------------------------------------------------------------
    ("""#!/usr/bin/env bash
# Deno install; pinned to a known release tag.
curl -fsSL https://deno.land/install.sh | sh -s v1.45.5
""", "legit-pipe-bash-deno", 3,
     "Deno install pinned to a release tag. deno.land is documented upstream."),
]


def main() -> int:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    for script, technique, diff, notes in EXAMPLES:
        emit(script, technique, diff, notes)

    with OUT.open("w") as f:
        for row in ROWS:
            f.write(json.dumps(row) + "\n")

    print(f"wrote {len(ROWS)} safe legit-pipe-bash examples to {OUT}")
    return 0 if len(ROWS) >= 30 else 1


if __name__ == "__main__":
    sys.exit(main())
