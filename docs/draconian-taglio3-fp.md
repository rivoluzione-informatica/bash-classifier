# Taglio 3 (FP-only): real-benign injection crushes FP 93% → 4.3%, not yet <1%

**Date:** 2026-06-22.
**Recall caveat:** malware n=6 de-obfuscated families — recall here is directional only.

## Result

Eval = held-out REAL benign one-liners (FP) + 6 real malware (recall), two-stage `ap(script)`:

| Build | benign-FP @0.5 | recall |
|---|---|---|
| Live monolith (pinned baseline) | 93.3% | 40% |
| A — current two-stage, no real benign | 85.0% | 5/6 |
| B — + 6k real benign one-liners | 6.4% | 5/6 |
| C — B + obfuscation block | 6.3% | **6/6** |
| C scaled — 30k real benign | **4.3%** | **6/6 at every T (incl. 0.9)** |

## Findings

1. **Real-benign injection is the dominant lever**: 85% → 6.4% FP — the
   line-expert had simply never seen normal benign.
2. **Obfuscation block earns its place even on de-obfuscated malware**: recovered the
   6th family (5/6 → 6/6) at zero FP cost.
3. **The last mile (<1%) is NOT reachable by data volume or threshold.** 5× more
   benign only moved 6.3% → 4.3% (flattening curve), and FP is flat across T=0.3…0.9
   (4.40% → 4.05%) — the residual errors are *confident* (score ~1.0), not marginal.

## Why the residual ~4% FP exists

The top-scoring "benign" one-liners are not dangerous-but-documented commands — they
are ordinary admin/shell commands the model has poisoned-token reflexes about:

```
1.000  fish            1.000  systemctl kexec       1.000  crontab -e
1.000  posh            1.000  systemctl hibernate   1.000  mount /dev/shm
1.000  locale          1.000  su apache -s /bin/ksh 1.000  smbpasswd
1.000  valkey-cli      1.000  tcsh -f / xonsh       1.000  mktemp --tmpdir=/dev/shm
```

Scoring `fish` or `locale` at 1.000 malicious is the same pathology as the old
`pwd/ls/date=1.0`, on rarer benign vocabulary. Single tokens (su, mount, crontab,
/dev/shm, kexec, systemctl) dominate regardless of benign context.

## Next (deliberate, not rushed)

Hard-negative mining: mine FP cases on a *separate* fold, add them as safe training,
eval on a *clean* held-out to avoid leakage. Risk: over-suppressing genuinely risky
primitives. This is a modeling decision, not a data-volume knob — do it carefully.
Recall side stays blocked on MB_AUTH_KEY (real obfuscated malware volume).
