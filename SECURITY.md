# Security policy

`bash-classifier` is a **defensive** security-research tool: it classifies Bash scripts as
safe/unsafe. This repository ships **no live malware** — real-malware corpora are referenced,
not redistributed (see [`dataset/real/README.md`](dataset/real/README.md)).

## Security considerations for users of the library

- **Untrusted model artifacts (pickle/joblib RCE).** Models are `joblib` pickles; loading a
  malicious `.pkl` can execute code. The loader verifies a **SHA-256 manifest** of every
  artifact before `joblib.load` (`bash_classifier/core/integrity.py`), and
  `ENFORCE_MODEL_INTEGRITY` defaults to `true`. Only load model bundles you built or trust;
  keep the manifest alongside the artifacts.
- **The classifier is not a sandbox.** A "safe" verdict is a *probabilistic, static* signal,
  not a guarantee. Do not execute untrusted scripts based on it; pair it with isolation.
- **Dual-use limits.** Static features cannot perfectly separate semantically-malicious but
  lexically-benign commands; see the README "Honest caveats".
- **Handling fetched malware.** If you build a real-malware eval set
  (`tools/fetch_malwarebazaar.py`), treat the samples as live: isolated VM/container, no
  network, password-protected archives. They are never committed here.

## Reporting a vulnerability

Please report security issues **privately** — open a GitHub Security Advisory (private) or
email the maintainer — rather than a public issue. We aim to acknowledge within a few days;
coordinated public disclosure after a fix, or 60 days from acknowledgement.
