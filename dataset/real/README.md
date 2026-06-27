# `dataset/real/` — real-derived corpora (NOT shipped; build locally)

This directory holds evaluation corpora derived from **real** sources. To respect
redistribution terms and to avoid shipping live malware, the actual `.jsonl` files are
**not** committed — only this recipe and `PROVENANCE.json` (sizes, sources, content hashes).
Build them locally when you want to reproduce the real-data evaluations.

The classifier itself trains on the **synthetic** datasets that ARE shipped (see the
repo README). The real corpora below are only for honest cross-corpus evaluation.

## `benign.jsonl` — real benign commands (39,481 rows)
Derived from external public sources (see `PROVENANCE.json`):
- one-liners: `nl2bash` + `tldr` (real human commands), via the **bash-datasets** repo;
- multi-line: maintainer bash from `oh-my-bash`, `bash-it`, `nvm`.

Build it:
```bash
export BASH_DATASETS_DIR=/path/to/bash-datasets/data   # the external dataset repo
bash tools/fetch_benign_real.sh                         # clones the benign github repos to /tmp
python tools/build_real_corpus.py                       # writes dataset/real/benign.jsonl
```

## `malware.jsonl` — real malware shell scripts (6 families)
**Intentionally excluded.** These are live malware samples (AWFULSHRED, Anubis,
DarkRadiation, IRCbot, ssh-exfil, wiper). We do not redistribute them. As
`PROVENANCE.json` notes, 6 samples are **not statistically meaningful** anyway — the
project's malware recall is measured on synthetic/diluted sets instead.

To assemble your own reference set for research, fetch from MalwareBazaar (abuse.ch):
```bash
export MB_AUTH_KEY=...            # free key from https://auth.abuse.ch/
python tools/fetch_malwarebazaar.py --file-type sh
```
Handle such samples only in an isolated environment. This is a **defensive** tool.
