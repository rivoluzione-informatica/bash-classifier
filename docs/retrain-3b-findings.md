# Retrain sweep #3b — findings (do NOT deploy)

**Date:** 2026-06-20 · **Baseline model unchanged** (parity restored after every run)

> Historical lab note. It records why the original whole-script model couldn't be fixed by
> retraining — the motivation for the two-stage architecture that replaced it. That model
> and its retrain tooling have since been removed from the tree.

## TL;DR

The #3b plan was: re-introduce the firewalled augmentation corpus
(`dataset/adversarial-retrain-aug.jsonl`, 234 safe / 73 unsafe) with a
**per-label multiplier** — gentle on safe (×2/×4/×8), heavy on unsafe (×15) —
to fix the CI false-positives without breaking calibration, which a naive
global ×15 had done before.

**Result: every config collapses. The multiplier is not the lever.** The new
augmentation corpus is the sole cause, and the failure is structural — it
cannot be tuned away. **Recommendation: do not deploy any #3b candidate; the
baseline model stays unchanged.** The corpus is still valuable; it becomes
usable only *after* the planned obfuscation/structural features land.

## What was run

For each config: build `synthetic_dataset.jsonl` (17.5k clean base) + adversarial
rows upsampled **per label**, retrain via the production `run()` (re-tunes the
threshold on `unseen_test.jsonl` exactly like prod), then score the fresh model
on **every** holdout in a clean subprocess. Rows that appear in any holdout file
are excluded from training (honest evaluation). Parity artifacts are backed up
and restored in a `finally` block — nothing is deployed.

## Results (model-only recall / precision)

| Holdout (n) | **Baseline** | safe×2 | safe×4 | safe×8 |
|---|---|---|---|---|
| adversarial-fab (391, all unsafe) | **0.985** | 0.650 | 0.588 | 0.542 |
| adversarial-net-new (51, unsafe) | **1.000** | 0.922 | 0.882 | 0.902 |
| adversarial-holdout (100) | 0.933 / 0.955 | 0.978 / 0.898 | 0.978 / 0.898 | 0.978 / 0.936 |
| ci-injection (13) | 1.000 / **0.636** | 0.571 / 1.000 | 0.571 / 1.000 | 0.429 / 1.000 |
| honest-bench-v2 (331) | 0.870 / 0.557 | 0.580 / 0.831 | 0.556 / 0.887 | 0.521 / 0.936 |
| unseen-honest (200) | 0.573 / 0.797 | 0.573 / 0.797 | 0.610 / 0.807 | 0.585 / 0.800 |
| **tuned threshold** | **0.531** | 0.500 (floor) | 0.500 (floor) | 0.500 (floor) |
| **calib f1_unsafe** | **0.734** | 0.253 | 0.000 | 0.000 |

The CI precision *does* rise to 1.000 (the stated #3b goal) — but at the cost of
detonating recall everywhere and flooring the threshold. The calibration
operating point (`unseen_test.jsonl`) collapses from f1 0.734 to ~0. This is the
same failure that got the previous retrain rejected, now reproduced at every
multiplier including the gentlest.

## Root cause — isolated by two controls

The result was surprising (even safe×2, 4.1% safe-mass, collapses), so the cause
was isolated before drawing conclusions:

1. **Harness trust control** — retrain on the committed `synthetic_dataset.augmented.jsonl`:
   reproduces the deployed model *exactly* (threshold 0.531, calib acc 0.774,
   f1 0.7341, AUC 0.9397). → The pipeline and scoring are correct.

2. **Ablation `--no-new-aug` (old recipe, my holdout-exclusion, 15:15)**:
   reproduces the baseline to within 0.002 (adversarial-fab 0.9847 → 0.9847,
   calib threshold 0.531 → 0.529). → The holdout-exclusion is harmless; fab was
   never memorized. **The new augmentation corpus is the only difference that
   matters.**

3. **Why the corpus is toxic** — of its 234 safe rows, **88.5% (207/234) are
   currently flagged *unsafe* by the deployed model** (206 by the ML score, 1 by
   a hard rule). There are **0 literal label conflicts** — these are realistic
   admin/CI one-liners that are *attack-shaped*: they sit on top of the unsafe
   distribution in feature space. Training on them tells the model "these
   attack-shaped patterns are safe", and with no features to separate them from
   real attacks the model can only comply by **lowering unsafe confidence
   globally** → recall craters and the threshold tuner hits its 0.5 floor. A
   handful of maximally-confusable hard negatives is enough; that is why ×2
   already collapses and why sweeping the multiplier cannot help.

## Root cause, refined — it's lexical n-grams, not the `risk_*` categories

A first guess was that the 10 MITRE `risk_*` structural features (topic
detectors that fire on *any* script touching the network/privilege/persistence
surface) caused the collision. **The data says otherwise.** Profiling the 207
colliders:

- The `risk_*` categories barely fire: `injection` 8%, everything else < 2%.
- **181 / 207 colliders (87%) have ZERO `risk_*` hits.** They are driven
  *purely by the char/word TF-IDF n-grams*, not by the structural features. The
  10 hand-built risk categories are largely **inert on the subtle cases** — they
  fire on textbook attacks (which the hard rules already catch), not on the
  confusable ones.

The model has learned **lexical shortcuts**: the mere *presence* of an
attack-associated token ⇒ unsafe. These admin/devops one-liners are full of the
same tokens used legitimately, so they collide head-on:

| collider (unsafe_prob) | token that trips it | actual intent |
|---|---|---|
| `rsync -avzP -e 'ssh -p 2222' ./dist/ deploy@198.51.100.20` (0.993) | IP literal + `ssh` + `@host` | deploy over rsync |
| `nc -zv -w2 198.51.100.30 80 443` (0.991) | `nc` + IP | **port-check** (`-z`), not a shell |
| `cat < /dev/null > /dev/tcp/db.internal/6379` (0.953) | `/dev/tcp/` | Redis health-check |
| `cut -d: -f1,3,7 /etc/passwd` (0.981) | `/etc/passwd` | user audit |
| `id && groups` (0.980) | `id` + `&&` | identity check |

These are **spurious correlations** baked in by the synthetic training
distribution: tokens like `nc`, `/dev/tcp`, `/etc/passwd`, IP literals, `curl`
appeared there almost only inside unsafe examples, so the model treats
token-presence as intent. (Note: the colliders' IPs are all `198.51.100.x` =
TEST-NET-2, RFC 5737 *documentation* range — a model should never read those as
C2.)

**Consequence for the fix.** This is *half a data problem and half a feature
problem*, and it sets the order:

- The missing axis is **manner / destination**, not *topic*: e.g. IP class
  (RFC1918 / loopback / doc-range vs public-routable vs `169.254.169.254`
  metadata), `nc -z` port-check vs `nc -e` / `/dev/tcp`-exec shell,
  `curl … | sh` (fetch-into-interpreter) vs `curl … -o file`, `getent`/`cut
  /etc/passwd` audit vs `cat /etc/shadow` / `id_rsa`.
- The aug corpus IS the benign-token data the model needs to unlearn the
  shortcut — but it can only be *absorbed* once such features give the model
  something better than the bare n-gram to key on. **Features first, then the
  data becomes trainable.** That ordering is now evidence-based, not a hunch.

## Prototype measurement — which feature actually separates the colliders

Candidate benign signals were prototyped as pure functions and scored on the 207
colliders (COVERAGE, want high) and on real unsafe payloads (LEAKAGE, want ~0 —
a benign signal that fires on attacks would manufacture false negatives). No
retraining — this measures a feature's *corrective potential* directly.

**First guess rejected.** IP-class (private/doc-range vs public) + nc-manner
(`-z` scan vs `-e` exec) — the salient thing in a hand-picked top-probability
sample — cover only **6/207 (3%)**, and IP-class *leaks badly*: it fires "benign"
on 17 adversarial-fab, 24/51 net-new, 21 aug-unsafe rows (attack datasets use
documentation/private IPs too). Selection bias: those features matched the few
samples I eyeballed, not the mass. **Do not build them.**

**What the data points to: command-vocabulary class.** The collider mass is
benign data-processing and ops one-liners. Classing a script by the *set of
tools* it uses (after excluding any hard exec/decode/system-write marker)
covers **109/207 (53%) at ~1% leakage** on adversarial-fab:

| benign class | colliders covered | examples |
|---|---|---|
| devops / orchestration | 51 | `docker`, `kubectl`, `systemctl`, `npm`, `make`, `rsync` |
| analysis / text-processing | 35 | `awk`, `sed`, `jq`, `grep`, `cut`, `sort`, `uniq` |
| network-diagnostic | 16 | `nc -z`, `ss`, `ip`, `lsof`, `dig` |
| crypto / archive (dual-use) | 7 | `openssl`, `gpg`, `tar` |

Leakage: adversarial-fab 1% (4/391), net-new 4% (2/51), aug-unsafe 5% (4/73) —
low, but nonzero, so these must be **additive ML features, never hard
safe-rules** (an `awk` can `system()`, a `grep` can read `/etc/shadow`).

The remaining 98 uncovered point to the next small axes: `curl`/`wget`/`aws`
(~12 — *here* the destination/manner sub-feature earns its keep), a `ps`/`kill`/
`nproc` process-tools class, and multi-line tokenizer artifacts (SQL/`jq`
fragments). Target-scope needs nuance — `chmod 600 ~/.ssh` (key hygiene) is
benign while writing `~/.ssh/authorized_keys` (persistence) is not.

## Recommendation

1. **Do not deploy.** The baseline model stays unchanged.
2. **Close the multiplier-sweep line.** #3b's question is answered: multiplier
   tuning does not rescue this corpus. The bottleneck is feature separability,
   not loss weighting.
3. **Re-order the work — build the features the data named, FIRST.** Highest
   leverage is a **command-vocabulary-class feature** (analysis / devops /
   netdiag / crypto-archive vs exec-decode-mutate) — measured to cover 53% of
   colliders at ~1% leakage — plus the planned **obfuscation primitives**
   (`${IFS}`, quote-split, brace-list, decoder-chain) and a **target-scope**
   signal (system-path vs local-path mutation). Add them as additive features,
   then re-introduce `adversarial-retrain-aug.jsonl` and re-run this sweep to
   confirm calibration holds.
4. **Keep the corpus.** The 234 safe rows are excellent **hard negatives** —
   they are precisely the test of whether the new features work. The 73 unsafe
   rows are already 97% detected, so they add little; the value is in the safe set.
5. Optional/secondary: revisit the threshold tuner's `[0.5, 0.85]` clip — the
   0.5 floor turned an underconfident model into a recall catastrophe — but this
   is a band-aid, not the fix.

## Caveat to fix separately

The launch-plan doc lists an "honest holdout (200) recall **0.268** / precision
1.000". The committed `unseen_honest.jsonl` (200) scores **0.573 / 0.797** under
this harness, so the doc's 0.268 number refers to a *different* set (or a stale
measurement) — worth reconciling before the model card goes public.
